#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""What a page holds behind the end of a file: tail.py <directory>

Maps the last page of every file and looks at the bytes behind the end. They have
to be zeros; anything else is of another file. Exit 0: all are zeros.
"""
import ctypes
import os
import sys

PAGE = 4096
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]

seen = bad = 0
for top, _, names in os.walk(sys.argv[1]):
    for name in names:
        path = os.path.join(top, name)
        if os.path.islink(path):
            continue
        fd = os.open(path, os.O_RDONLY)
        size = os.fstat(fd).st_size
        if size % PAGE:
            at = libc.mmap(None, PAGE, 1, 1, fd, size - size % PAGE)  # PROT_READ, MAP_SHARED
            if at == ctypes.c_void_p(-1).value:
                sys.exit(f"mmap {path}: {os.strerror(ctypes.get_errno())}")
            behind = ctypes.string_at(at, PAGE)[size % PAGE:]
            libc.munmap(at, PAGE)
            seen += 1
            if behind.strip(b"\0"):
                bad += 1
                print(f"{path}: {len(behind) - behind.count(0)} bytes that are no zeros behind {size}")
        os.close(fd)
print(f"{seen} files, {bad} bad")
sys.exit(bad != 0 or seen == 0)
