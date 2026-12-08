"""A byte-level TCP proxy that records every HTTP request a quack client sends, so a test can
replay one raw over a fresh connection (IDENTITY-CONTRACT I8: connection ids are bearer credentials)."""

import http.client
import socket
import threading


class RecordingProxy:
    def __init__(self, target_port):
        self.target_port = target_port
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.streams = []  # raw client->server bytes, one bytearray per TCP connection
        self.lock = threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            upstream = socket.create_connection(("localhost", self.target_port))
            buf = bytearray()
            with self.lock:
                self.streams.append(buf)
            threading.Thread(target=self._pipe, args=(client, upstream, buf), daemon=True).start()
            threading.Thread(target=self._pipe, args=(upstream, client, None), daemon=True).start()

    @staticmethod
    def _pipe(src, dst, record):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                if record is not None:
                    record.extend(data)
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def requests(self):
        """Every recorded POST body, in order."""
        bodies = []
        with self.lock:
            streams = [bytes(s) for s in self.streams]
        for raw in streams:
            pos = 0
            while True:
                head_end = raw.find(b"\r\n\r\n", pos)
                if head_end < 0:
                    break
                head = raw[pos:head_end].decode("latin-1")
                length = 0
                for line in head.split("\r\n")[1:]:
                    if line.lower().startswith("content-length:"):
                        length = int(line.split(":", 1)[1])
                body = raw[head_end + 4 : head_end + 4 + length]
                if head.startswith("POST") and len(body) == length:
                    bodies.append(body)
                pos = head_end + 4 + length
        return bodies

    def replay(self, body):
        """Sends one recorded body to the server over a new connection; returns the raw response."""
        conn = http.client.HTTPConnection("localhost", self.target_port, timeout=30)
        conn.request("POST", "/quack", body=body, headers={"Content-Type": "application/vnd.duckdb"})
        data = conn.getresponse().read()
        conn.close()
        return data

    def close(self):
        self.sock.close()
