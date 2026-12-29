#!/usr/bin/env python3
"""Builds the wasm package and runs index.html in a browser without a window.

    python3 crates/sfs-wasm/tests/browser/run.py [browser ...]

`browser`: a program, or `chrome` and `firefox` (default: those that are
found).  Needs the target wasm32-unknown-unknown and wasm-bindgen-cli in the
version Cargo.lock names (WASM_BINDGEN: its path).  Exit 1 when a check fails.
"""
import functools
import http.server
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading

HERE = pathlib.Path(__file__).resolve().parent
CRATE = HERE.parents[1]
KNOWN = {
    "chrome": ["google-chrome", "chromium", "chromium-browser", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"],
    "firefox": ["firefox", "/Applications/Firefox.app/Contents/MacOS/firefox"],
}


def build(site):
    lock = (CRATE.parents[1] / "Cargo.lock").read_text()
    want = re.search(r'name = "wasm-bindgen"\nversion = "([^"]+)"', lock).group(1)
    tool = os.environ.get("WASM_BINDGEN", "wasm-bindgen")
    have = subprocess.run([tool, "--version"], capture_output=True, text=True, check=True).stdout.split()[1]
    if have != want:
        sys.exit(f"wasm-bindgen {want} is needed, {tool} is {have}: cargo install wasm-bindgen-cli --version {want}")
    # From the directory of the crate: its .cargo/config.toml selects the
    # source of random numbers.
    subprocess.run(["cargo", "build", "--release", "--locked", "--target", "wasm32-unknown-unknown"], cwd=CRATE, check=True)
    target = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", CRATE.parents[1] / "target"))
    wasm = target / "wasm32-unknown-unknown/release/sfs_wasm.wasm"
    subprocess.run([tool, "--target", "web", "--out-dir", site / "pkg", wasm], check=True)
    shutil.copy(HERE / "index.html", site)


def run(browser, site):
    """The report of the page, None when none came."""
    report, came = [], threading.Event()

    class Handler(http.server.SimpleHTTPRequestHandler):
        def do_POST(self):
            report.append(self.rfile.read(int(self.headers["Content-Length"])).decode())
            self.send_response(204)
            self.end_headers()
            came.set()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=site))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/index.html"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        if "firefox" in pathlib.Path(browser).name.lower():
            args = ["--headless", "--no-remote", "--profile", profile, url]
        else:
            args = ["--headless=new", "--no-first-run", f"--user-data-dir={profile}", url]
        process = subprocess.Popen([browser, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        came.wait(120)
        process.terminate()
        process.wait()
    server.shutdown()
    return report[0] if report else None


def main():
    found = {name: next(filter(None, map(shutil.which, places)), None) for name, places in KNOWN.items()}
    browsers = [found.get(b) or b for b in sys.argv[1:]] or list(filter(None, found.values()))
    if not browsers:
        sys.exit("no browser found")
    failed = False
    with tempfile.TemporaryDirectory() as site:
        build(pathlib.Path(site))
        for browser in browsers:
            report = run(browser, site)
            print(f"== {browser}\n{report or 'no report within 120 s'}")
            failed |= report is None or not report.endswith(", 0 failed")
    sys.exit(failed)


main()
