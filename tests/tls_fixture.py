"""Generate and serve an ephemeral TLS identity for synthetic loopback tests."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from threading import Thread
import os
import shutil
import ssl
import subprocess
import sys

from tests.http_fixture import NumericHTTPServer


@dataclass(frozen=True)
class TlsMaterial:
    ca_pem: Path
    cert_pem: Path
    key_pem: Path


def openssl_path() -> str | None:
    configured = os.environ.get("WIRESIFT_TEST_OPENSSL")
    if configured:
        return shutil.which(configured)
    if executable := shutil.which("openssl"):
        return executable
    if sys.platform == "win32":
        installed = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        return shutil.which(str(installed / "Git" / "usr" / "bin" / "openssl.exe"))
    return None


def local_tls_material(directory: Path, *, subject_alt_names: str = "DNS:localhost") -> TlsMaterial:
    """Use a caller-owned temporary directory for the fixture's test-only keys."""
    executable = openssl_path()
    if executable is None:
        raise RuntimeError("OpenSSL was unavailable for the synthetic TLS fixture")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    ca_pem = directory / "fixture-ca.pem"
    ca_key = directory / "fixture-ca.key"
    cert_pem = directory / "fixture-identity.pem"
    key_pem = directory / "fixture-identity.key"
    request_pem = directory / "fixture-request.pem"
    configuration = directory / "fixture-openssl.cnf"
    configuration.write_text(f"""[req]
prompt = no
distinguished_name = request_name

[request_name]
CN = WireSift Synthetic TLS Fixture

[fixture_ca]
basicConstraints = critical,CA:true
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash

[fixture_server]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = {subject_alt_names}
""", encoding="ascii")

    def generate(*args: str | Path):
        result = subprocess.run(
            [executable, *map(str, args)], capture_output=True, timeout=20,
        )
        if result.returncode:
            details = result.stderr.decode(errors="replace").strip()
            raise RuntimeError(f"OpenSSL could not generate synthetic TLS material: {details}")

    generate("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2", "-set_serial", "1",
             "-config", configuration, "-extensions", "fixture_ca", "-subj", "/CN=WireSift Test CA",
             "-keyout", ca_key, "-out", ca_pem)
    generate("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-config", configuration,
             "-keyout", key_pem, "-out", request_pem)
    generate("x509", "-req", "-sha256", "-days", "2", "-set_serial", "2", "-in", request_pem,
             "-CA", ca_pem, "-CAkey", ca_key, "-extfile", configuration, "-extensions", "fixture_server",
             "-out", cert_pem)
    return TlsMaterial(ca_pem, cert_pem, key_pem)


ServerNameCallback = Callable[[ssl.SSLSocket, str | None, ssl.SSLContext], None]


class _TlsHTTPServer(NumericHTTPServer):
    def __init__(
        self, material: TlsMaterial, handler: type[BaseHTTPRequestHandler],
        server_name_callback: ServerNameCallback | None,
    ):
        self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self._tls.load_cert_chain(material.cert_pem, material.key_pem)
        if server_name_callback is not None:
            self._tls.set_servername_callback(server_name_callback)
        super().__init__(("127.0.0.1", 0), handler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(5)
        try:
            return self._tls.wrap_socket(connection, server_side=True), address
        except OSError:
            connection.close()
            raise


@contextmanager
def serve_tls_origin(
    material: TlsMaterial, handler: type[BaseHTTPRequestHandler], *, host: str = "localhost",
    server_name_callback: ServerNameCallback | None = None,
) -> Iterator[str]:
    """Run an actual TLS server bound to IPv4 loopback for one test scope."""
    with _TlsHTTPServer(material, handler, server_name_callback) as origin:
        worker = Thread(target=origin.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"https://{host}:{origin.server_port}"
        finally:
            origin.shutdown()
            worker.join()
