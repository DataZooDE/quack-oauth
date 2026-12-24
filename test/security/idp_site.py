"""A site on localhost for the tests of requests: it notes what arrives and answers, well or badly, as told."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import ssl
import subprocess
import threading
import time


def certificate(directory):
    """A self-signed certificate for localhost, and its key."""
    cert, key = f"{directory}/cert.pem", f"{directory}/key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj",
                    "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert],
                   check=True, capture_output=True)
    return cert, key


class Request:
    def __init__(self, handler):
        self.at = time.monotonic()
        self.method = handler.command
        self.path = handler.path
        self.headers = {name.lower(): value for name, value in handler.headers.items()}
        self.body = handler.rfile.read(int(self.headers.get("content-length", "0"))).decode()
        self.peer = handler.client_address


class Reply:
    """What a handler can do with a request."""

    def __init__(self, handler, over):
        self.handler = handler
        self.over = over

    def raw(self, data):
        self.handler.wfile.write(data)
        self.handler.wfile.flush()

    def send(self, status, document=None, headers=(), body=None):
        body = json.dumps(document).encode() if body is None else body
        lines = [f"HTTP/1.1 {status} X", f"Content-Length: {len(body)}", *(f"{n}: {v}" for n, v in headers)]
        self.raw("\r\n".join(lines).encode() + b"\r\n\r\n" + body)

    def cut(self, document):
        """The whole document, but the head has announced more."""
        body = json.dumps(document).encode()
        self.raw(f"HTTP/1.1 200 X\r\nContent-Length: {len(body) + 9}\r\n\r\n".encode() + body)
        self.handler.close_connection = True

    def trickle(self, document, pause=0.5):
        body = json.dumps(document).encode()
        self.raw(f"HTTP/1.1 200 X\r\nContent-Length: {len(body) + 100000}\r\n\r\n".encode() + body)
        while not self.over.wait(pause):
            self.raw(b" ")

    def silence(self):
        self.over.wait()
        self.handler.close_connection = True

    def drop(self):
        self.handler.close_connection = True


class Site:
    """`answer(reply, request)` is called for each request, several at a time."""

    def __init__(self, answer, tls=None, port=0):
        self.answer = answer
        self.requests = []
        self.over = threading.Event()
        self.arrived = threading.Semaphore(0)
        site = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True

            def handle_any(self):
                request = Request(self)
                site.requests.append(request)
                site.arrived.release()
                try:
                    site.answer(Reply(self, site.over), request)
                except OSError:
                    self.close_connection = True

            do_GET = do_POST = handle_any

            def log_message(self, *args):
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def finish_request(self, sock, address):
                if tls:
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.load_cert_chain(*tls)
                    sock = context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
                with sock:
                    super().finish_request(sock, address)

            def handle_error(self, sock, address):
                pass

        self.server = Server(("127.0.0.1", port), Handler)
        self.url = f"{'https://localhost' if tls else 'http://127.0.0.1'}:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def wait_for_request(self, seconds=10):
        assert self.arrived.acquire(timeout=seconds), "no request arrived"

    def close(self):
        self.over.set()
        self.server.shutdown()
        self.server.server_close()


def closed_port():
    """An address that refuses connections, and the socket that keeps others away from its port until it is closed."""
    held = socket.socket()
    held.bind(("127.0.0.1", 0))
    return f"http://127.0.0.1:{held.getsockname()[1]}", held
