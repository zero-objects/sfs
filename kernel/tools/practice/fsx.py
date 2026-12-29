# SPDX-License-Identifier: GPL-2.0
"""Random work on a few files at once, compared with a copy in memory.

  fsx.py <directory> <seed> <operations>

Every thread has a file: reads, writes, truncates, shared mappings, fsync, and
from time to time a drop of the page cache. The last state is kept next to the
directory's files under <directory>/../fsx-<seed>-<n>, so that a run with 0
operations compares the files again, after a new mount."""
import ctypes, mmap, os, random, sys, threading, traceback

LARGE = 3 << 20


def work(path, keep, seed, ops, errors):
    try:
        rnd = random.Random(seed)
        want = bytearray()
        if ops == 0:
            with open(keep, "rb") as f:
                want = bytearray(f.read())
        fd = os.open(path, os.O_RDWR | (os.O_CREAT | os.O_TRUNC if ops else 0), 0o600)

        def compare(what):
            size = os.fstat(fd).st_size
            if size != len(want):
                raise AssertionError(f"{what}: size {size}, not {len(want)}")
            got = os.pread(fd, len(want) + 1, 0)
            while len(got) < len(want):
                more = os.pread(fd, len(want) + 1 - len(got), len(got))
                if not more:
                    break
                got += more
            if got != want:
                at = next((i for i, (a, b) in enumerate(zip(got, want)) if a != b), min(len(got), len(want)))
                raise AssertionError(f"{what}: differs at {at} of {len(want)}: {got[at:at + 8].hex()}, not {bytes(want[at:at + 8]).hex()}")

        for i in range(ops):
            limit = LARGE if rnd.random() < 0.9 else 24 << 20
            op = rnd.choice("wwwwrrrttmmfsdq")
            pos = rnd.randrange(len(want) + 1) if rnd.random() < 0.8 else rnd.randrange(limit)
            size = rnd.choice((1, 100, 4096, 5000, 65536, 300000))
            size = rnd.randrange(1, size + 1)
            if rnd.random() < 0.3:
                pos &= ~4095
                size = (size + 4095) & ~4095
            what = f"{os.path.basename(path)} seed {seed} operation {i} {op} {pos}+{size}"
            if op == "w":
                data = rnd.randbytes(size)
                done = 0
                while done < size:
                    done += os.pwrite(fd, data[done:], pos + done)
                if len(want) < pos + size:
                    want.extend(bytes(pos + size - len(want)))
                want[pos:pos + size] = data
            elif op == "r":
                got = os.pread(fd, size, pos)
                if got != want[pos:pos + size]:
                    raise AssertionError(f"{what}: read differs")
            elif op == "t":
                size = rnd.randrange(limit) if rnd.random() < 0.5 else rnd.randrange(len(want) + 1)
                os.ftruncate(fd, size)
                if size < len(want):
                    del want[size:]
                else:
                    want.extend(bytes(size - len(want)))
            elif op == "m" and want:
                with mmap.mmap(fd, len(want)) as m:
                    pos = rnd.randrange(len(want))
                    size = min(size, len(want) - pos)
                    if m[pos:pos + size] != want[pos:pos + size]:
                        raise AssertionError(f"{what}: mapping differs")
                    data = rnd.randbytes(size)
                    m[pos:pos + size] = data
                    want[pos:pos + size] = data
                    # Behind the end of the file there are zeros, and what is
                    # written there does not come back.
            elif op == "f":
                os.fsync(fd)
            elif op == "s" and i % 5 == 0:
                ctypes.CDLL(None).syncfs(fd)
            elif op == "d":
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            elif op == "q" and i % 3 == 0:
                compare(what)
        compare("the end")
        if ops:
            os.close(fd)
            with open(keep, "wb") as f:
                f.write(want)
    except BaseException:
        errors.append(traceback.format_exc(limit=1))


def main():
    base, seed, ops = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    errors, threads = [], []
    for n in range(4):
        keep = os.path.join(os.path.dirname(os.path.abspath(base)), f"fsx-{seed}-{n}")
        t = threading.Thread(target=work, args=(os.path.join(base, f"fsx{seed}-{n}"), keep, seed * 100 + n, ops, errors))
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    print("\n".join(errors) if errors else "the same")
    sys.exit(bool(errors))


main()
