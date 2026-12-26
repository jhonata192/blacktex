import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from blackex_artex.evidencias import LojaEvidencias
from blackex_artex.grafo import GrafoBlackex
from tools import blackex_evidence_tools, blackex_exploit_tools


def _http_server():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = f"response:{self.path}".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _configure_scope(monkeypatch, tmp_path):
    db_path = tmp_path / "engagement.db"
    graph = GrafoBlackex(db_path)
    graph.escopo("allow", "127.0.0.1")
    monkeypatch.setattr(blackex_exploit_tools, "_db", lambda: str(db_path))
    monkeypatch.setattr("blackex_artex.gate._db", lambda: str(db_path))
    return db_path


def test_raw_http_tool_returns_and_persists_exact_exchange_evidence(tmp_path, monkeypatch):
    db_path = _configure_scope(monkeypatch, tmp_path)
    server = _http_server()
    url = f"http://127.0.0.1:{server.server_port}/raw"
    request = f"GET /raw HTTP/1.1\r\nHost: 127.0.0.1:{server.server_port}\r\n\r\n"
    try:
        result = json.loads(blackex_exploit_tools.blackex_raw_http({
            "url": url, "requests": json.dumps([request]),
        }))
    finally:
        server.shutdown()
        server.server_close()

    assert result["success"] is True
    traffic_id = result["respostas"][0]["traffic_id"]
    evidence = LojaEvidencias(db_path, tmp_path / "evidencias")
    row = evidence.con.execute(
        "SELECT req_body,resp_body,status,capture_source FROM bx_trocas WHERE id=?",
        (traffic_id,),
    ).fetchone()
    assert row["req_body"].decode() == request
    assert b"response:/raw" in row["resp_body"]
    assert row["status"] == 200
    assert row["capture_source"] == "active_probe"
    assert evidence._troca_integra(evidence.con.execute(
        "SELECT * FROM bx_trocas WHERE id=?", (traffic_id,)).fetchone())


def test_race_http_tool_captures_each_parallel_exchange(tmp_path, monkeypatch):
    db_path = _configure_scope(monkeypatch, tmp_path)
    server = _http_server()
    url = f"http://127.0.0.1:{server.server_port}/race"
    request = f"GET /race HTTP/1.1\r\nHost: 127.0.0.1:{server.server_port}\r\n\r\n"
    try:
        result = json.loads(blackex_exploit_tools.blackex_race_http({
            "url": url, "request": request, "n": 3, "timeout": 2,
        }))
    finally:
        server.shutdown()
        server.server_close()

    assert result["success"] is True
    traffic_ids = result["traffic_ids"]
    assert len(traffic_ids) == 3
    evidence = LojaEvidencias(db_path, tmp_path / "evidencias")
    rows = evidence.con.execute(
        "SELECT status,capture_source FROM bx_trocas WHERE id IN (?,?,?)", traffic_ids
    ).fetchall()
    assert len(rows) == 3
    assert {(row["status"], row["capture_source"]) for row in rows} == {(200, "active_probe")}

    monkeypatch.setattr(blackex_evidence_tools, "_db", lambda: str(db_path))
    graph = GrafoBlackex(db_path)
    (goal_id,) = graph.definir_goals(["test race evidence flow"])
    intent_id = graph.add_intent(goal_id, "capture race result")
    finding_id = graph.report_finding(intent_id, "Race observation", "info", "race", "responses differ")
    attached = json.loads(blackex_evidence_tools.blackex_attach_evidence({
        "achado_id": finding_id, "troca_ids": traffic_ids + [999999],
        "role": "supporting", "nota": "parallel response set",
    }))
    assert attached["success"] is False
    assert len(attached["attached"]) == 3
    assert attached["failed"][0]["troca_id"] == 999999
    assert len(evidence.trocas_do_achado(finding_id)) == 3


def test_desync_tool_captures_each_variant_exchange(tmp_path, monkeypatch):
    db_path = _configure_scope(monkeypatch, tmp_path)
    server = _http_server()
    try:
        result = json.loads(blackex_exploit_tools.blackex_desync_probe({
            "host": "127.0.0.1", "porta": server.server_port, "timeout": 1,
        }))
    finally:
        server.shutdown()
        server.server_close()

    assert result["success"] is True
    traffic_ids = result["traffic_ids"]
    assert set(traffic_ids) == {"CL.TE", "TE.CL", "TE.TE"}
    assert all(traffic_ids.values())
    evidence = LojaEvidencias(db_path, tmp_path / "evidencias")
    rows = evidence.con.execute(
        "SELECT req_body,resp_body,status,capture_source FROM bx_trocas "
        "WHERE id IN (?,?,?)", list(traffic_ids.values()),
    ).fetchall()
    assert len(rows) == 3
    assert all(b"Transfer-Encoding:" in row["req_body"] for row in rows)
    assert all(100 <= row["status"] <= 599 and row["capture_source"] == "active_probe"
               for row in rows)


def test_raw_http_routes_socket_access_through_egress_governor(tmp_path, monkeypatch):
    _configure_scope(monkeypatch, tmp_path)
    server = _http_server()
    calls = []

    class GovernorSpy:
        def chamar(self, url, sender):
            calls.append(url)
            return sender(url)

    monkeypatch.setattr(
        "blackex_decepticon.ofensivo._governador", lambda: GovernorSpy())
    url = f"http://127.0.0.1:{server.server_port}/governed"
    request = f"GET /governed HTTP/1.1\r\nHost: 127.0.0.1:{server.server_port}\r\n\r\n"
    try:
        from blackex_artex.exploracao import raw_http
        responses = raw_http(url, [request], timeout=2)
    finally:
        server.shutdown()
        server.server_close()

    assert calls == [url]
    assert responses[0].status == 200
