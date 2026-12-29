# ACLs, setgid and umask: a mount shows what a file system on the disk shows.
import os, struct, sys
os.chdir(sys.argv[1]); A, D, N = "system.posix_acl_access", "system.posix_acl_default", 0xffffffff
acl = lambda *e: struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *x) for x in e)
named = lambda u, g, m, o: acl((1, u, N), (2, 7, 1234), (4, g, N), (16, m, N), (32, o, N))
def show(p):
    s = os.lstat(p); x = {n: os.getxattr(p, n, follow_symlinks=False).hex() for n in sorted(os.listxattr(p, follow_symlinks=False)) if n.startswith("system.")}
    print(p, oct(s.st_mode), s.st_uid, s.st_gid, x)
def touch(p, mode=0o666): os.close(os.open(p, os.O_CREAT | os.O_WRONLY | os.O_EXCL, mode))
os.umask(0o077); os.mkdir("acl"); os.chdir("acl"); show("."); touch("a"); show("a")
os.setxattr("a", A, acl((1, 6, N), (4, 4, N), (32, 4, N))); show("a")
os.setxattr("a", A, named(6, 4, 7, 0)); show("a"); os.chmod("a", 0o751); show("a"); os.utime("a", (1, 2)); show("a")
os.removexattr("a", A); show("a")
g = [x for x in os.getgroups() if x != os.getgid()]; g = g[0] if g else 1
os.mkdir("d", 0o777); os.chown("d", -1, g); os.chmod("d", 0o2775); show("d"); touch("d/plain"); show("d/plain"); os.mkdir("d/od"); show("d/od")
os.setxattr("d", D, named(7, 5, 7, 5)); show("d"); touch("d/f"); show("d/f"); os.mkdir("d/s"); show("d/s"); touch("d/s/x", 0o600); show("d/s/x"); os.symlink("f", "d/l"); show("d/l")
os.setxattr("d", D, acl((1, 7, N), (4, 5, N), (32, 0, N))); touch("d/m"); show("d/m"); os.mkdir("d/t"); show("d/t")
os.rename("d/f", "d/m"); show("d/m"); open("d/m", "w").write("x"); show("d/m"); os.truncate("d/m", 0); show("d/m")
