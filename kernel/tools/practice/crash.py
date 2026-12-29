# SPDX-License-Identifier: GPL-2.0
"""Every state a crash can leave behind.

  crash.py <work directory> <cipher> <operations> <points>

A container is mounted on a dm-log-writes device, which keeps every write and
flush in their order. Names come and go, files are written, overwritten in place
and synced, some of it as a database does: a few blocks and an fdatasync, many times
in a row. Whenever a sync has returned, the log gets a mark. Then the device is
put together again as it was at many points of the log: everything up to a flush,
and of the writes after it a random part, as a disk with a cache may keep them.
For each of them

  * the kernel mounts it, and so does FUSE (every fourth);
  * the names are those of one moment, not before the last sync;
  * a file has the content it was given, or none if it was new and not synced;
  * a block that is overwritten in place has one of its versions, whole, and not
    one from before the last sync;
  * a file that grows has all up to the last sync, and nothing else behind it;
  * fsck.sfs finds nothing.

<work directory> has the key (32 bytes) as "key". The programs come from PATH."""
import ctypes, json, mmap, os, random, re, struct, subprocess, sys

SECTOR = 512
FLUSH, FUA, DISCARD, MARK = 1, 2, 4, 8
SIZE = 160 << 20      # the driver has a log from 128 MiB on
BLOCKS = 400          # of 4 KiB, overwritten in place
OTHERS = "blocks", "grown"
GROWN = random.Random(77).randbytes(3 << 20)


def run(*args, **kw):
    r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kw)
    if r.returncode:
        raise RuntimeError(f"{' '.join(args)}: exit code {r.returncode}: {r.stdout.strip()[-600:]}")
    return r.stdout.strip()


def syncfs(fd):
    """Of this file system only: the log device must not wait for the disk."""
    if ctypes.CDLL(None, use_errno=True).syncfs(fd):
        raise OSError(ctypes.get_errno(), "syncfs")


def body(ident):
    """The content of file number `ident`."""
    r = random.Random(ident)
    return (b"%08d" % ident) + r.randbytes(r.choice((0, 10, 3000, 9000, 70000, 300000)))


def block(nr, gen):
    return struct.pack("<II", nr, gen) + random.Random(nr * 1000003 + gen).randbytes(4088)


class Names:
    """What the directory tree holds: path -> file number, or None for a directory."""

    def __init__(self):
        self.v = {}

    def below(self, d):
        return [p for p in self.v if p.startswith(d + "/")]

    def apply(self, op):
        kind, a, b = op["op"], op.get("a"), op.get("b")
        if kind == "create":
            self.v[a] = op["id"]
        elif kind == "mkdir":
            self.v[a] = None
        elif kind in ("unlink", "rmdir"):
            del self.v[a]
        elif kind == "link":
            self.v[b] = self.v[a]
        elif kind == "rename":
            for p in self.below(a):
                self.v[b + p[len(a):]] = self.v.pop(p)
            self.v[b] = self.v.pop(a)


def load(mnt, dm, count, seed):
    """Do the work and return its log."""
    rnd = random.Random(seed)
    names, log, gen = Names(), [], [0] * BLOCKS
    ident, size = 0, 0
    path = os.path.join(mnt, "blocks")
    with open(path, "wb") as f:
        for i in range(BLOCKS):
            f.write(block(i, 0))
    fd, grown = os.open(path, os.O_RDWR), os.open(os.path.join(mnt, "grown"), os.O_RDWR | os.O_CREAT)
    mapped = mmap.mmap(fd, BLOCKS * 4096)

    def mark(kind, **more):
        log.append({"op": kind, **more})
        run("dmsetup", "message", dm, "0", "mark", f"m{len(log)}")

    def write(first, n, through_map=False):
        for i in range(first, min(BLOCKS, first + n)):
            gen[i] += 1
            if through_map:
                mapped[i * 4096:(i + 1) * 4096] = block(i, gen[i])
            else:
                os.pwrite(fd, block(i, gen[i]), i * 4096)
            log.append({"op": "write", "nr": i, "gen": gen[i]})

    syncfs(fd)
    mark("sync")
    for _ in range(count):
        dirs = [""] + [p for p, i in names.v.items() if i is None]
        files = [p for p, i in names.v.items() if i is not None]
        fresh = f"{rnd.choice(dirs)}/n{rnd.randrange(60)}"
        kind = rnd.choice(("create",) * 6 + ("mkdir", "unlink", "unlink", "link", "rename", "rename", "renamedir", "rmdir") + ("write",) * 5 + ("fsync", "syncfile", "sync", "database", "grow"))
        op = None
        if kind == "create" and fresh not in names.v:
            ident += 1
            op = {"op": "create", "a": fresh, "id": ident}
            with open(mnt + fresh, "wb") as f:
                f.write(body(ident))
        elif kind == "mkdir" and fresh not in names.v and fresh.count("/") < 5:
            op = {"op": "mkdir", "a": fresh}
            os.mkdir(mnt + fresh)
        elif kind == "unlink" and files:
            op = {"op": "unlink", "a": rnd.choice(files)}
            os.unlink(mnt + op["a"])
        elif kind == "link" and files and fresh not in names.v:
            op = {"op": "link", "a": rnd.choice(files), "b": fresh}
            os.link(mnt + op["a"], mnt + fresh)
        elif kind == "rename" and files:
            a, b = rnd.choice(files), rnd.choice(files + [fresh])
            if a != b and names.v.get(b, 0) is not None and names.v.get(b) != names.v[a]:
                op = {"op": "rename", "a": a, "b": b}
                os.rename(mnt + a, mnt + b)
        elif kind == "renamedir" and len(dirs) > 1:
            a = rnd.choice(dirs[1:])
            if fresh not in names.v and not fresh.startswith(a + "/"):
                op = {"op": "rename", "a": a, "b": fresh}
                os.rename(mnt + a, mnt + fresh)
        elif kind == "rmdir":
            empty = [d for d in dirs[1:] if not names.below(d)]
            if empty:
                op = {"op": "rmdir", "a": rnd.choice(empty)}
                os.rmdir(mnt + op["a"])
        elif kind == "write":
            write(rnd.randrange(BLOCKS), rnd.choice((1, 2, 40)))
        elif kind == "database":
            for _ in range(rnd.randrange(2, 12)):
                for _ in range(rnd.choice((1, 1, 3))):
                    write(rnd.randrange(BLOCKS), rnd.choice((1, 1, 2, 9)), rnd.random() < 0.3)
                if rnd.random() < 0.2:
                    mapped.flush()
                else:
                    os.fdatasync(fd)
                mark("fsync")
        elif kind == "grow":
            for _ in range(rnd.randrange(2, 9)):
                more = min(rnd.choice((1, 100, 5000, 40000)), len(GROWN) - size)
                os.pwrite(grown, GROWN[size:size + more], size)
                size += more
                log.append({"op": "grow", "size": size})
                os.fdatasync(grown)
                mark("growsync")
        elif kind == "fsync":
            os.fsync(fd)
            mark("fsync")
        elif kind == "syncfile" and files:
            a = rnd.choice(files)
            f = os.open(mnt + a, os.O_RDONLY)
            os.fsync(f)
            os.close(f)
            mark("syncfile", id=names.v[a])
        elif kind == "sync":
            syncfs(fd)
            mark("sync")
        if op:
            log.append(op)
            names.apply(op)
    syncfs(fd)
    mapped.close()
    os.close(fd)
    os.close(grown)
    mark("sync")
    return log


def entries(path):
    """(sector, count, flags, offset of the data, mark) of a dm-log-writes device."""
    with open(path, "rb") as f:
        magic, version, count, sector = struct.unpack("<QQQI", f.read(28))
        assert magic == 0x6A736677736872 and version == 1, "no log"
        at = sector
        for _ in range(count):
            f.seek(at)
            head = f.read(sector)
            start, n, flags, length = struct.unpack_from("<QQQQ", head)
            at += sector
            name = head[32:32 + length].split(b"\0")[0].decode() if flags & MARK else None
            yield start * sector, n * sector, flags, at, name
            if not flags & DISCARD:
                at += n * sector


def tree(mnt):
    got = {}
    for d, subs, files in os.walk(mnt, onerror=lambda e: (_ for _ in ()).throw(e)):
        for s in subs:
            got[os.path.join(d, s)[len(mnt):]] = None
        for f in files:
            p = os.path.join(d, f)
            if p[len(mnt) + 1:] not in OTHERS:
                with open(p, "rb") as h:
                    got[p[len(mnt):]] = h.read()
    return got


def judge(mnt, log, done):
    """Compare a mount with the log, of which the first `done` entries are synced."""
    last_sync = max((i for i in range(done) if log[i]["op"] in ("sync", "fsync", "growsync", "syncfile")), default=-1)
    got = tree(mnt)
    names, synced = Names(), set()
    ids = {}
    for p, data in got.items():
        ids[p] = None if data is None else int(data[:8]) if data else 0
        if data and data != body(ids[p]):
            return f"{p}: content of file {ids[p]} is not whole ({len(data)} of {len(body(ids[p]))} bytes)"
    match, least = False, {}
    for i, op in enumerate(log):
        if op["op"] in ("create", "mkdir", "unlink", "rmdir", "link", "rename"):
            if i > last_sync and same(names.v, ids, synced):
                match = True
            names.apply(op)
        if i <= last_sync:
            if op["op"] == "sync":
                synced |= {x for x in names.v.values() if x}
            elif op["op"] == "syncfile":
                synced.add(op["id"])
    if not match and not same(names.v, ids, synced):
        return f"the names are those of no moment after entry {last_sync}: {sorted(ids.items())[:12]}"
    # Blocks: what the last sync of the file has seen, or later.
    pending, most = {}, {}
    long = [0, 0]                       # the file that grows: synced, written
    for i, op in enumerate(log):
        if op["op"] == "write":
            pending[op["nr"]] = most[op["nr"]] = op["gen"]
        elif op["op"] == "grow":
            long[1] = op["size"]
        elif i <= last_sync:
            if op["op"] in ("sync", "fsync"):
                least.update(pending)
            if op["op"] in ("sync", "growsync"):
                long[0] = long[1]
    if last_sync < 0 and not os.path.exists(os.path.join(mnt, "blocks")):
        return None
    with open(os.path.join(mnt, "blocks"), "rb") as f:
        for nr in range(BLOCKS):
            data = f.read(4096)
            n, gen = struct.unpack_from("<II", data) if len(data) == 4096 else (-1, -1)
            if n != nr or data != block(nr, gen):
                return f"block {nr}: not one of its versions"
            if not least.get(nr, 0) <= gen <= most.get(nr, 0):
                return f"block {nr}: version {gen}, not {least.get(nr, 0)} to {most.get(nr, 0)}"
    with open(os.path.join(mnt, "grown"), "rb") as f:
        data = f.read()
    if data != GROWN[:len(data)] or not long[0] <= len(data) <= long[1]:
        return f"the file that grows: {len(data)} bytes, not {long[0]} to {long[1]}, or not its own"
    return None


def same(want, got, synced):
    """got has 0 for an empty file, which is right for one that was never synced."""
    return want.keys() == got.keys() and all(
        got[p] == i or (got[p] == 0 and i and i not in synced) for p, i in want.items())


def main():
    work, cipher, count, points = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    key, mnt = os.path.join(work, "key"), os.path.join(work, "mnt")
    disk, logfile, dm = os.path.join(work, "disk"), os.path.join(work, "log"), "sfs-crash"
    seed = int(os.environ.get("CRASH_SEED", "1"))
    os.makedirs(mnt, exist_ok=True)
    for p, size in ((disk, SIZE), (logfile, 6 << 30)):
        if os.path.exists(p):
            os.unlink(p)
        with open(p, "wb") as f:
            f.truncate(size)
    run("mkfs.sfs", "-f", "-c", cipher, "--key-file", key, disk, str(SIZE))
    base = os.path.join(work, "base")
    run("cp", "--sparse=always", disk, base)

    subprocess.run(["modprobe", "dm-log-writes"], stderr=subprocess.DEVNULL)
    a, b = run("losetup", "-f", "--show", disk), run("losetup", "-f", "--show", logfile)
    try:
        run("dmsetup", "create", dm, "--table", f"0 {SIZE // 512} log-writes {a} {b}")
        try:
            run("mount.sfs", f"/dev/mapper/{dm}", mnt, "-o", f"key-file={key}")
            try:
                log = load(mnt, dm, count, seed)
            finally:
                run("umount", mnt)
        finally:
            run("dmsetup", "remove", "--retry", dm)
    finally:
        run("losetup", "-d", a)
        run("losetup", "-d", b)
    with open(os.path.join(work, "log.json"), "w") as f:
        json.dump(log, f)

    # The points: after a flush, with a random part of what follows it.
    rnd = random.Random(seed)
    parts, now = [], []
    for e in entries(logfile):
        now.append(e)
        if e[2] & (FLUSH | FUA):
            parts.append(now)
            now = []
    parts.append(now)
    chosen = set(rnd.sample(range(len(parts)), min(points, len(parts))))
    image, tested, broken, done = os.path.join(work, "image"), 0, 0, 0
    with open(logfile, "rb") as f, open(base, "r+b") as out:
        def apply(e, to):
            sector, size, flags, at, name = e
            if size:
                to.seek(sector)
                if flags & DISCARD:
                    to.write(bytes(size))
                else:
                    f.seek(at)
                    to.write(f.read(size))

        for n, part in enumerate(parts):
            if n in chosen:
                out.flush()
                run("cp", "--sparse=always", base, image)
                with open(image, "r+b") as img:
                    keep = rnd.choice((0, 0.5, 0.9, 1))
                    for e in part:
                        # A mark says that a sync has returned: what it
                        # needs is in the parts before this one.
                        if e[2] & FUA and not e[2] & FLUSH and e[1] > SECTOR and rnd.random() < 0.7:
                            # On its way: some of its sectors.
                            for at in range(0, e[1], SECTOR):
                                if rnd.random() < 0.8:
                                    apply((e[0] + at, SECTOR, 0, e[3] + at, None), img)
                        elif rnd.random() < keep and not e[2] & (FLUSH | FUA):
                            apply(e, img)
                tested += 1
                error = test(image, mnt, key, log, done, fuse=tested % 4 == 0)
                if error:
                    broken += 1
                    run("cp", "--sparse=always", image, os.path.join(work, f"broken-{cipher}-{n}"))
                    print(f"part {n} of {len(parts)}, {done} entries done, kept {keep}: {error}")
            for e in part:
                # The target writes a mark of its own at the end.
                if e[4] and re.fullmatch(r"m\d+", e[4]):
                    done = max(done, int(e[4][1:]))
                apply(e, out)
    print(f"{cipher}: {len(log)} operations, {len(parts)} flushes, {tested} states tested, {broken} broken")
    sys.exit(broken != 0 or tested == 0)


def test(image, mnt, key, log, done, fuse):
    """The image is as after a crash: mount it, compare, check."""
    try:
        if fuse:
            other = image + ".fuse"
            run("cp", "--sparse=always", image, other)
            p = subprocess.Popen(["sfs-mount", other, mnt, "--key-file", key], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            for _ in range(1200):
                if os.path.ismount(mnt) or p.poll() is not None:
                    break
                subprocess.run(["sleep", "0.05"])
            if p.poll() is not None:
                return "FUSE: " + p.stdout.read().decode()[-300:]
            if not os.path.ismount(mnt):
                p.kill()
                p.wait()
                return "FUSE: not mounted after a minute"
            error = judge(mnt, log, done)
            p.terminate()
            p.wait()
            if error:
                return "FUSE: " + error
        loop = run("losetup", "-f", "--show", image)
        try:
            run("mount.sfs", loop, mnt, "-o", f"key-file={key}")
            try:
                error = judge(mnt, log, done)
                with open(os.path.join(mnt, "after"), "wb") as f:
                    f.write(b"after")
            finally:
                run("umount", mnt)
        finally:
            run("losetup", "-d", loop)
        if error:
            return error
        run("fsck.sfs", "-n", "--key-file", key, image)
    except (RuntimeError, OSError, ValueError) as e:
        return str(e)
    return None


main()
