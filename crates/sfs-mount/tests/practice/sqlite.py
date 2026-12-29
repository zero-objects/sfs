# SQLite with both journals, a temporary file without a name, copytree.
import os, shutil, sqlite3, sys, tempfile
m = sys.argv[1]
os.chdir(m)
for mode in ("delete", "wal"):
    p = f"db-{mode}"
    c = sqlite3.connect(p)
    assert c.execute(f"pragma journal_mode={mode}").fetchone()[0] == mode
    c.execute("create table t(a integer primary key, b text)")
    for i in range(300):
        with c:
            c.execute("insert into t values(?,?)", (i, "x" * (i * 7 % 900)))
    d = sqlite3.connect(p)
    assert d.execute("select count(*), sum(length(b)) from t").fetchone() == (300, sum(i * 7 % 900 for i in range(300)))
    try:
        with c:
            c.execute("delete from t")
            raise KeyError
    except KeyError:
        pass
    assert d.execute("select count(*) from t").fetchone()[0] == 300
    assert d.execute("pragma integrity_check").fetchone()[0] == "ok"
    c.close(); d.close()
    os.remove(p)
with tempfile.TemporaryFile(dir=m) as f:
    f.write(b"z" * 5_000_000); f.seek(4_999_990)
    assert f.read() == b"z" * 10
os.makedirs("ct/a"); open("ct/a/f", "w").write("f"); os.symlink("a/f", "ct/l")
shutil.copytree("ct", "ct2", symlinks=True)
assert os.path.islink("ct2/l") and os.readlink("ct2/l") == "a/f"
shutil.rmtree("ct"); shutil.rmtree("ct2")
assert not [n for n in os.listdir(".") if n.startswith(("db-", "ct"))], os.listdir(".")
