#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Single pages of a large file in no order: pages.py <directory> <loop device>

A fragment is opened as one, 4 MiB of it in a file of 96 MiB. What the driver
reads from the device for one page has to serve the other pages of the fragment
as well: with mmap and MADV_RANDOM, and for writes of part of a page. Then two
processes read mapped pages while a third one writes and syncs: every page has
to hold what was written last before the read, or something newer.
"""
import array
import mmap
import os
import random
import sys
import time

top, device = sys.argv[1], os.path.basename(sys.argv[2])
path, size = os.path.join(top, "pages"), 96 << 20
count, words, wrong = size // 4096, 4096 // 8, []


def page(n, state):
    return array.array("Q", [n << 32 | state]) * words


def cold(fd):
    os.fsync(fd)
    with open("/proc/sys/vm/drop_caches", "w") as f:
        f.write("3")


def sectors():
    with open(f"/sys/block/{device}/stat") as f:
        return int(f.read().split()[2])


def cost(what, fd, work):
    cold(fd)
    before, t = sectors(), time.time()
    work()
    read, t = (sectors() - before) * 512, time.time() - t
    print(f"{what}: {read >> 20} MiB read in {t:.2f} s")
    if read > 2 * size:
        wrong.append(what)


def mapped(fd):
    m = mmap.mmap(fd, size, prot=mmap.PROT_READ)
    m.madvise(mmap.MADV_RANDOM)
    return m


def look(got, n, low, high):
    """Page n holds a state of [low, high], or two while a write is under way."""
    got = array.array("Q", got)
    if min(got) < (n << 32 | low) or max(got) > (n << 32 | high):
        return f"page {n}: {min(got):#x} to {max(got):#x}, wanted {low} to {high}"
    return None


def touch(fd):
    m, r = mapped(fd), random.Random(1)
    for n in (r.randrange(count) for _ in range(3000)):
        bad = look(m[n * 4096:(n + 1) * 4096], n, 0, 0)
        if bad:
            wrong.append(bad)
    m.close()


def poke(fd):
    r = random.Random(2)
    for n in (r.randrange(count) for _ in range(500)):
        os.pwrite(fd, page(n, 0)[:10].tobytes(), n * 4096 + 8 * r.randrange(words - 10))


def reader(fd, seed, begun, done, end):
    m, r, reads = mapped(fd), random.Random(seed), 0
    while time.time() < end:
        n = r.randrange(count)
        low = done[n]
        got = m[n * 4096:(n + 1) * 4096]
        bad = look(got, n, low, begun[n])
        if bad:
            print(bad)
            os._exit(1)
        reads += 1
        if reads % 300 == 0:
            m.madvise(mmap.MADV_DONTNEED)
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    print(f"{reads} pages read beside the writer")
    sys.stdout.flush()
    os._exit(0)


def writer(fd, begun, done, end):
    r, rounds = random.Random(3), 0
    while time.time() < end and rounds < 150:
        first = r.randrange(count - 2048)
        for _ in range(60):
            n = first + r.randrange(2048)
            begun[n] += 1
            os.pwrite(fd, page(n, begun[n]).tobytes(), n * 4096)
            done[n] = begun[n]
        os.fsync(fd)
        rounds += 1
    print(f"{rounds} rounds of 60 pages written")
    sys.stdout.flush()
    os._exit(0)


with open(path, "wb") as f:
    for n in range(count):
        f.write(page(n, 0).tobytes())
fd = os.open(path, os.O_RDWR)
cost("mapped pages in no order", fd, lambda: touch(fd))
cost("writes of part of a page", fd, lambda: poke(fd))
begun, done = (memoryview(mmap.mmap(-1, 4 * count)).cast("I") for _ in range(2))
sys.stdout.flush()
end, children = time.time() + 10, []
for work in (lambda: writer(fd, begun, done, end), lambda: reader(fd, 4, begun, done, end), lambda: reader(fd, 5, begun, done, end)):
    pid = os.fork()
    if pid == 0:
        try:
            work()
        finally:
            os._exit(1)
    children.append(pid)
wrong += [f"child {i}" for i, pid in enumerate(children) if os.waitpid(pid, 0)[1]]
cold(fd)
for n in range(count):
    if os.pread(fd, 4096, n * 4096) != page(n, done[n]).tobytes():
        wrong.append(f"page {n} at the end")
print(f"wrong: {wrong[:5]}")
sys.exit(bool(wrong))
