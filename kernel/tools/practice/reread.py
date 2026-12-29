#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Reads a file while it grows into larger fragments: reread.py <directory> [rounds]

A read that a commit overtakes is done again with what the commit left, and that
can be fragments of another size. Every read has to give the bytes that were
written; a kernel with KASAN also reports a buffer that was too small.
"""
import os
import random
import sys
import threading

top, rounds = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 60
rnd = random.Random(7)
path = os.path.join(top, "reread")
data = rnd.randbytes(5 << 20)
wrong = []


def reader(fd, small, stop):
    r = random.Random(small)
    while not stop.is_set():
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        at = r.randrange(small)
        got = os.pread(fd, 4096, at)
        if got != data[at:at + len(got)] or len(got) < min(4096, small - at):
            wrong.append(at)


for n in range(rounds):
    small, large = rnd.choice(((3000, 60000), (20000, 300000), (100000, 1 << 20), (250000, 5 << 20)))
    with open(path, "wb") as f:
        f.write(data[:small])
        f.flush()
        os.fsync(f.fileno())
        stop, fd = threading.Event(), os.open(path, os.O_RDONLY)
        threads = [threading.Thread(target=reader, args=(fd, small, stop)) for _ in range(3)]
        for t in threads:
            t.start()
        for to in (large // 2, large):
            f.write(data[f.tell():to])
            f.flush()
            os.fsync(f.fileno())
        stop.set()
        for t in threads:
            t.join()
        os.close(fd)
    with open(path, "rb") as f:
        if f.read() != data[:large]:
            wrong.append(-n)
    os.unlink(path)
print(f"{rounds} rounds, wrong: {wrong[:5]}")
sys.exit(bool(wrong))
