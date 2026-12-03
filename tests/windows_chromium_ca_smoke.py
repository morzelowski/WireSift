"""Verify installed Chromium trusts only the CA provisioned in its own profile."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import select
import socket
import socketserver
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread

from tests.tls_fixture import local_tls_material, openssl_path, serve_tls_origin


class _Origin(BaseHTTPRequestHandler):
    hits: list[str] = []
    marker = "wiresift-browser-ca-trust-verified"

    def do_GET(self) -> None:
        self.__class__.hits.append(self.path)
        body = f"<html><body>{self.marker}</body></html>".encode("ascii")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=us-ascii")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *args: object) -> None:
        pass


class _ConnectProxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, origin_port: int):
        self.origin_port = origin_port
        self.connects: list[str] = []
        super().__init__(("127.0.0.1", 0), _ConnectHandler)


class _ConnectHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        client = self.request
        client.settimeout(8)
        header = bytearray()
        while not header.endswith(b"\r\n\r\n") and len(header) < 8192:
            data = client.recv(1)
            if not data:
                return
            header.extend(data)
        first = bytes(header).split(b"\r\n", 1)[0]
        expected = f"CONNECT localhost:{self.server.origin_port} HTTP/1.1".encode("ascii")
        if first != expected:
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        self.server.connects.append(first.decode("ascii"))
        with socket.create_connection(("127.0.0.1", self.server.origin_port), timeout=8) as upstream:
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            while True:
                ready, _, _ = select.select((client, upstream), (), (), 8)
                if not ready:
                    return
                for source in ready:
                    try:
                        payload = source.recv(65536)
                    except (ConnectionResetError, ConnectionAbortedError, TimeoutError):
                        return
                    if not payload:
                        return
                    destination = upstream if source is client else client
                    try:
                        destination.sendall(payload)
                    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
                        return


@contextmanager
def _serve_connect_proxy(origin_port: int):
    with _ConnectProxy(origin_port) as proxy:
        worker = Thread(target=proxy.serve_forever, daemon=True)
        worker.start()
        try:
            yield proxy
        finally:
            proxy.shutdown()
            worker.join()


def _browse(browser: Path, profile: Path, proxy_port: int, url: str) -> subprocess.CompletedProcess[bytes]:
    profile.mkdir(parents=True, exist_ok=True)
    return subprocess.run(
        [str(browser), f"--user-data-dir={profile}", "--incognito", "--headless=new", "--disable-gpu",
         "--disable-background-networking", "--no-first-run", "--no-default-browser-check",
         f"--proxy-server=http://127.0.0.1:{proxy_port}", "--proxy-bypass-list=<-loopback>",
         "--dump-dom", url],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install-dir", required=True, type=Path)
    arguments = parser.parse_args()
    if sys.platform != "win32":
        parser.error("this smoke requires Windows")
    if openssl_path() is None:
        parser.error("the synthetic TLS fixture needs the Git for Windows OpenSSL binary")
    installed = arguments.install_dir.resolve(strict=True)
    helper = installed / "Runtime" / "WireSiftProject.exe"
    browser = installed / "Chromium" / "chrome.exe"
    manifest = installed / "licenses" / "Chromium" / "Payload.json"
    if not helper.is_file() or not browser.is_file() or not manifest.is_file():
        parser.error("the installed helper or Chromium payload is missing")
    if json.loads(manifest.read_text(encoding="utf-8"))["version"] != "158.0.8127.88-1.1":
        parser.error("the installed Chromium version is not the pinned Windows build")

    with TemporaryDirectory(prefix="wiresift-browser-ca-smoke-") as scratch:
        root = Path(scratch)
        material = local_tls_material(root / "tls")
        der = ssl.PEM_cert_to_DER_cert(material.ca_pem.read_text(encoding="ascii"))
        fingerprint = sha256(der).hexdigest()
        profiles = root / "WireSift" / "Chromium"
        trusted = profiles / ("ca-" + fingerprint)
        trusted.mkdir(parents=True)
        public_ca = trusted / "WireSift-CA.pem"
        public_ca.write_bytes(material.ca_pem.read_bytes())
        provision_command = [
            str(helper), "--desktop-browser-ca-trust", str(trusted), str(public_ca), fingerprint,
            "158.0.8127.88-1.1",
        ]
        provision = subprocess.run(
            provision_command,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
        )
        assert provision.returncode == 0 and provision.stdout == fingerprint.encode("ascii") and not provision.stderr, (
            f"Installed CA helper failed (exit={provision.returncode}, stderr={provision.stderr[:300]!r})"
        )
        assert (trusted / "Default" / "ServerCertificate").is_file()
        assert not any(path.name.endswith(".key") for path in trusted.rglob("*"))

        _Origin.hits = []
        with serve_tls_origin(material, _Origin) as origin:
            origin_port = int(origin.rsplit(":", 1)[1])
            with _serve_connect_proxy(origin_port) as proxy:
                url = origin + "/verified"
                before = len(proxy.connects)
                negative = _browse(browser, profiles / "plain", proxy.server_address[1], url)
                assert len(proxy.connects) > before, "Untrusted Chromium did not use the test proxy"
                assert _Origin.marker.encode("ascii") not in negative.stdout and not _Origin.hits, (
                    "Untrusted Chromium unexpectedly accepted the synthetic TLS authority"
                )

                before = len(proxy.connects)
                positive = _browse(browser, trusted, proxy.server_address[1], url)
                assert positive.returncode == 0, (
                    f"Trusted Chromium failed (exit={positive.returncode}, stderr={positive.stderr[:300]!r})"
                )
                assert len(proxy.connects) > before, "Trusted Chromium did not use the test proxy"
                assert _Origin.marker.encode("ascii") in positive.stdout and _Origin.hits == ["/verified"], (
                    f"Trusted Chromium did not load the HTTPS fixture (stderr={positive.stderr[:300]!r})"
                )
                provision_again = subprocess.run(
                    provision_command, stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
                )
                assert (provision_again.returncode == 0
                        and provision_again.stdout == fingerprint.encode("ascii")
                        and not provision_again.stderr), (
                    "Installed CA helper could not reprovision the profile after Chromium exited "
                    f"(exit={provision_again.returncode}, stderr={provision_again.stderr[:300]!r})"
                )
    print("Installed Windows Chromium 158 verified trusted and untrusted HTTPS controls and profile CA reuse.")


if __name__ == "__main__":
    main()
