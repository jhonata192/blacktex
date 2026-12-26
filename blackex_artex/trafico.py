"""Trafego (ARTEX traffic/) no Blackex: o proxy HTTP de gravacao.

O proxy local (127.0.0.1:porta) intercepta as chamadas HTTP dos workers e
grava TUDO no bx_trocas (evidencia automatica — o padrao do traffic do
ARTEX: o worker fala e a plataforma grava). O gate (deny) aplica antes de
cada CONNECT.
"""
from __future__ import annotations

import socket
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit

RECUSA = "Blocked by hook:"


class _ProxyServer(ThreadingHTTPServer):
    db_path: str


class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _host_deny(self, host: str) -> bool:
        """O gate (deny) antes de tocar o alvo (a mesma decisao do grafo)."""
        try:
            server = cast(_ProxyServer, self.server)
            con = sqlite3.connect(server.db_path)
            r = con.execute(
                "SELECT 1 FROM bx_escopo WHERE regra='deny' AND ? LIKE '%'||alvo||'%'",
                (host,)).fetchone()
            con.close()
            return bool(r)
        except Exception:
            return False

    def _registrar(self, metodo, url, req_body, status, resp_headers, resp_body):
        from .evidencias import LojaEvidencias

        server = cast(_ProxyServer, self.server)
        loja = LojaEvidencias(server.db_path, Path(server.db_path).parent / "evidencias")
        try:
            loja.registrar_troca(
                metodo, url, dict(self.headers) if self.headers else {},
                req_body or b"", status, resp_headers, resp_body or b"",
                capture_source="proxy_capture")
        except (OSError, sqlite3.Error, TypeError, ValueError, RuntimeError) as e:
            self.log_error("failed to persist exchange evidence: %s", e)
        finally:
            loja.con.close()

    def _encaminhar(self, url: str, corpo: bytes | None) -> None:
        from urllib.request import Request, urlopen
        host = urlsplit(url).hostname or ""
        if self._host_deny(host):
            self.send_response(403)
            self.send_header("X-Blackex-Gate", "deny")
            self.end_headers()
            self.wfile.write(f"{RECUSA} alvo em deny: {host}".encode())
            self._registrar(self.command, url, corpo or b"", 403, {}, f"{RECUSA}".encode())
            return
        try:
            req = Request(url, data=corpo, method=self.command)
            for k, v in (self.headers.items() if self.headers else []):
                if k.lower() not in ("host", "content-length", "connection"):
                    req.add_header(k, v)
            r = urlopen(req, timeout=30)
            corpo_resp = r.read(1_000_000)
            self.send_response(r.status)
            for k, v in (r.headers.items() if r.headers else []):
                if k.lower() not in ("transfer-encoding", "content-length", "connection"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(corpo_resp)))
            self.end_headers()
            self.wfile.write(corpo_resp)
            self._registrar(self.command, url, corpo or b"", r.status,
                            dict(r.headers) if r.headers else {}, corpo_resp)
        except Exception as e:
            msg = f"proxy error: {type(e).__name__}: {e}".encode()
            self.send_response(502)
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)
            self._registrar(self.command, url, corpo or b"", 502, {}, msg)

    def do_GET(self):
        self._encaminhar(self.path, None)

    def do_POST(self):
        tam = int(self.headers.get("Content-Length") or 0)
        corpo = self.rfile.read(tam) if tam else None
        self._encaminhar(self.path, corpo)

    def do_PUT(self):
        self.do_POST()

    def log_message(self, *a):
        pass


class ProxyDeTrafego:
    """O proxy de gravacao: start() sobe em 127.0.0.1:porta aleatoria;
    os workers usam HTTP_PROXY=http://127.0.0.1:porta e TUDO que falarem
    vira evidencia no bx_trocas."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def start(self) -> int:
        from pathlib import Path
        from blackex_artex.evidencias import LojaEvidencias

        store = LojaEvidencias(self.db_path, Path(self.db_path).parent / "evidencias")
        store.con.close()
        self.httpd = _ProxyServer(("127.0.0.1", 0), _ProxyHandler)
        self.httpd.db_path = self.db_path
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()
        return self.httpd.server_address[1]

    def parar(self) -> None:
        if self.httpd:
            self.httpd.shutdown()
