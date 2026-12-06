#!/usr/bin/env python3
"""Files: read, copy and change files in a container that has no shell or tar.

echo's image has no shell. It has its certificate in a Secret at /certs and serves files from
/tmp/static, so client can fetch each change over HTTP.
"""

import os
import sys
import tempfile
from collections.abc import Callable

from common import CONTEXT, ROOT, check, done, run_in, step, wait_ready
from teletap_driver import Teletap, TeletapError


def fetch(path: str) -> str:
    """Fetches a path of echo from client and returns the body."""
    out = run_in("client", "client", "curl", "-sS", "-m", "3", f"http://echo{path}")
    return out.stdout or out.stderr


def file_error(call: Callable[[], object]) -> int | None:
    """Returns the HTTP status of the TeletapError that call raises, or None if it succeeds."""
    try:
        call()
    except TeletapError as e:
        print(e)
        return e.status
    return None


def main() -> int:
    wait_ready()
    with Teletap(CONTEXT) as tt:
        step("read echo's certificate and copy /certs out")
        print(tt.files("demo/echo", "/certs"))
        with open(os.path.join(ROOT, "demo", "certs", "echo.pem"), "rb") as f:
            cert = f.read()
        got = tt.read_file("demo/echo", "/certs/tls.crt")
        check("the certificate is read through the Secret's symlinks", got == cert)
        with tempfile.TemporaryDirectory() as tmp:
            tt.copy_from("demo/echo", "/certs", tmp)
            with open(os.path.join(tmp, "tls.crt"), "rb") as f:
                check("/certs is copied as a directory", f.read() == cert)

            step("copy a directory into echo and fetch a file of it over HTTP")
            os.makedirs(os.path.join(tmp, "site", "sub"))
            with open(os.path.join(tmp, "site", "sub", "page.txt"), "w") as f:
                f.write("page\n")
            tt.copy_to("demo/echo", os.path.join(tmp, "site"), "/tmp/static", uid=1000)
        page = tt.files("demo/echo", "/tmp/static/sub/page.txt")[0]
        check("the directory is copied with owner 1000", page["uid"] == 1000, page)
        check("echoserver serves the copied file", fetch("/static/sub/page.txt") == "page\n")

        step("write a file, move it, link to it and chmod its directory")
        written = tt.write_file("demo/echo", "/tmp/static/hello.txt", "hello\n")
        print(written)
        check("a new file gets mode 0644 and owner root",
              written[0]["mode"] == "0644" and written[0]["uid"] == 0, written[0])  # fmt: skip
        tt.mkdir("demo/echo", "/tmp/static/new")
        tt.move("demo/echo", "/tmp/static/hello.txt", "/tmp/static/new/hello.txt")
        tt.symlink("demo/echo", "/tmp/static/link.txt", "new/hello.txt")
        tt.chmod("demo/echo", "/tmp/static/new", 0o700, recursive=True)
        listing = tt.files("demo/echo", "/tmp/static")
        print(listing)
        link = listing.where(name="link.txt")
        check("the symlink points to the moved file",
              link and link[0]["link_target"] == "new/hello.txt", link)  # fmt: skip
        check("chmod applies below the directory",
              tt.files("demo/echo", "/tmp/static/new")[0]["mode"] == "0700")  # fmt: skip
        check(
            "echoserver serves the file through the symlink", fetch("/static/link.txt") == "hello\n"
        )

        step("remove the directory, and try to write to the read-only Secret")
        refused = file_error(lambda: tt.remove("demo/echo", "/tmp/static/new"))
        check("a directory that is not empty is not removed", refused == 409, refused)
        removed = tt.remove("demo/echo", "/tmp/static/new", recursive=True)
        print(removed)
        # echoserver answers a missing file with its echo of the request.
        check("echoserver no longer serves the file", fetch("/static/link.txt") != "hello\n")
        refused = file_error(lambda: tt.write_file("demo/echo", "/certs/tls.crt", "x"))
        check("the read-only Secret refuses writes", refused == 400, refused)
    return done()


if __name__ == "__main__":
    sys.exit(main())
