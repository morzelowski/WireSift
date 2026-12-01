"""Shared HTTP fixtures for local synthetic capture tests."""

from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer
from threading import Thread


REQUEST_PATH = "/synthetic/inventory-check"
REQUEST_BODY = b'{"fixture":"wire-check-request"}'
RESPONSE_BODY = b'{"fixture":"wire-check-response"}'


class NumericHTTPServer(ThreadingHTTPServer):
    def server_bind(self) -> None:
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address


class SyntheticOrigin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if self.path != REQUEST_PATH or self.rfile.read(length) != REQUEST_BODY:
            self.send_error(400)
            return
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(RESPONSE_BODY)))
        self.end_headers()
        self.wfile.write(RESPONSE_BODY)

    def log_message(self, *_):
        pass


@contextmanager
def serve_origin():
    with NumericHTTPServer(("127.0.0.1", 0), SyntheticOrigin) as origin:
        worker = Thread(target=origin.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{origin.server_port}"
        finally:
            origin.shutdown()
            worker.join()


def request_through_proxy(
    port: int, origin: str, *, fixture: str = "inventory", proxy_host: str = "127.0.0.1",
) -> tuple[int, bytes]:
    client = HTTPConnection(proxy_host, port, timeout=5)
    try:
        client.request(
            "POST", f"{origin}{REQUEST_PATH}", REQUEST_BODY,
            {"Content-Type": "application/json", "X-Fixture": fixture},
        )
        with client.getresponse() as response:
            return response.status, response.read()
    finally:
        client.close()
