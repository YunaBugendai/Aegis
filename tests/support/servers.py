"""Local mock servers. Nothing in the test-suite talks to a real network host."""
from __future__ import annotations

import http.server
import socket
import socketserver
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

Response = tuple[int, list[tuple[str, str]], "bytes | str"]


@dataclass
class Req:
    method: str
    path: str
    headers: dict[str, str]

    @property
    def host(self) -> str:
        return self.headers.get("host", "")


class _Httpd(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):  # noqa: ANN001 - silence handshake noise
        pass


class SiteServer:
    """Threaded HTTP(S) server driven by ``app(req) -> (status, headers, body)``."""

    def __init__(self, app: Callable[[Req], Response], *, tls: tuple[str, str] | None = None,
                 delay: float = 0.0) -> None:
        self.app = app
        self.delay = delay
        self.requests: list[Req] = []
        self.lock = threading.Lock()
        self.concurrent = 0
        self.max_concurrent = 0
        server = self
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):  # noqa: ANN002
                pass

            def _handle(self) -> None:
                req = Req(self.command, self.path, {k.lower(): v for k, v in self.headers.items()})
                with parent.lock:
                    parent.requests.append(req)
                    parent.concurrent += 1
                    parent.max_concurrent = max(parent.max_concurrent, parent.concurrent)
                try:
                    if parent.delay:
                        time.sleep(parent.delay)
                    status, headers, body = parent.app(req)
                    data = body.encode() if isinstance(body, str) else body
                    self.send_response_only(status)
                    self.send_header("Date", "Thu, 01 Jan 2026 00:00:00 GMT")
                    names = {k.lower() for k, _ in headers}
                    for k, v in headers:
                        self.send_header(k, v)
                    if "content-length" not in names:
                        self.send_header("Content-Length", str(len(data)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(data)
                finally:
                    with parent.lock:
                        parent.concurrent -= 1

            do_GET = do_HEAD = do_OPTIONS = do_POST = do_PUT = do_DELETE = do_PATCH = _handle

        del server
        self.httpd = _Httpd(("127.0.0.1", 0), Handler)
        self.tls = tls is not None
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*tls)
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self._thread = threading.Thread(target=lambda: self.httpd.serve_forever(poll_interval=0.01), daemon=True)

    @property
    def scheme(self) -> str:
        return "https" if self.tls else "http"

    def url(self, path: str = "/", host: str = "127.0.0.1") -> str:
        return f"{self.scheme}://{host}:{self.port}{path}"

    def paths(self) -> list[str]:
        with self.lock:
            return [r.path for r in self.requests]

    def __enter__(self) -> SiteServer:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class RawServer:
    """Accepts a connection, reads the request head, then lets ``behavior`` misbehave on the socket."""

    def __init__(self, behavior: Callable[[socket.socket], None]) -> None:
        outer = behavior

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                sock: socket.socket = self.request
                sock.settimeout(5)
                try:
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        part = sock.recv(4096)
                        if not part:
                            return
                        buf += part
                    outer(sock)
                except OSError:
                    pass

        class Srv(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

            def handle_error(self, request, client_address):  # noqa: ANN001
                pass

        self.srv = Srv(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self._thread = threading.Thread(target=lambda: self.srv.serve_forever(poll_interval=0.01), daemon=True)

    def url(self, path: str = "/") -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def __enter__(self) -> RawServer:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.srv.shutdown()
        self.srv.server_close()


@dataclass
class Counter:
    n: int = 0
    seen: list[str] = field(default_factory=list)


class TlsOnlyServer:
    """Accepts TLS handshakes with a caller-supplied SSLContext and immediately closes. For TLS probes."""

    def __init__(self, ctx) -> None:
        self.ctx = ctx
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.05)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self.handshakes = 0
        self._t = threading.Thread(target=self._loop, daemon=True)

    def _loop(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except (TimeoutError, OSError):
                continue
            try:
                conn.settimeout(2)
                self.ctx.wrap_socket(conn, server_side=True).close()
                self.handshakes += 1
            except OSError:
                conn.close()

    def __enter__(self) -> TlsOnlyServer:
        self._t.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop = True
        self._t.join(1)
        self.sock.close()
