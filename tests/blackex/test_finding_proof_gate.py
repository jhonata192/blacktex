import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from blackex_artex.evidencias import LojaEvidencias
from blackex_artex.grafo import GrafoBlackex
from tools import blackex_evidence_tools


def _session(tmp_path):
    db_path = tmp_path / "engagement.db"
    graph = GrafoBlackex(db_path)
    (goal_id,) = graph.definir_goals(["verify access control"])
    graph.iniciar_engajamento(goal_id, "https://target.example")
    intent_id = graph.add_intent(goal_id, "test protected endpoint")
    finding_id = graph.report_finding(
        intent_id, "Unauthorized access", "high", "idor", "repeatable request")
    evidence = LojaEvidencias(db_path, tmp_path / "evidence")
    return graph, evidence, goal_id, finding_id


def test_finding_needs_in_scope_proof_traffic_before_it_proves_goal(tmp_path):
    graph, evidence, goal_id, finding_id = _session(tmp_path)
    assert not graph.prove_goal(goal_id, finding_id, "candidate only")

    graph.escopo("allow", "target.example")
    baseline = evidence.registrar_troca(
        "GET", "https://target.example/private", {}, "", 401, {}, "login required")
    proof = evidence.registrar_troca(
        "GET", "https://target.example/private", {"Cookie": "test"}, "", 200,
        {}, "private record", capture_source="active_probe")
    evidence.marcar_provas_verificadas([proof])
    evidence.anexar(finding_id, baseline, "control request", role="baseline")
    assert not graph.prove_goal(goal_id, finding_id, "baseline is insufficient")

    evidence.anexar(finding_id, proof, "reproduced unauthorized response", role="proof")
    assert graph.con.execute(
        "SELECT confianca FROM bx_achados WHERE id=?", (finding_id,)
    ).fetchone()[0] == "confirmado"
    assert graph.prove_goal(goal_id, finding_id, "bound proof traffic")


def test_out_of_scope_or_tampered_traffic_cannot_confirm_finding(tmp_path):
    graph, evidence, _, finding_id = _session(tmp_path)
    graph.escopo("allow", "target.example")
    outside = evidence.registrar_troca(
        "GET", "https://other.example/private", {}, "", 200, {}, "private record")
    with pytest.raises(ValueError, match="fora do escopo"):
        evidence.anexar(finding_id, outside, role="proof")

    sibling = evidence.registrar_troca(
        "GET", "https://sibling.example/private", {}, "", 200,
        {}, "private record", capture_source="active_probe")
    graph.escopo("allow", "sibling.example")
    evidence.marcar_provas_verificadas([sibling])
    with pytest.raises(ValueError, match="alvo do engajamento"):
        evidence.anexar(finding_id, sibling, role="proof")

    scoped = evidence.registrar_troca(
        "GET", "https://target.example/private", {}, "", 200, {}, "private record",
        capture_source="active_probe")
    evidence.marcar_provas_verificadas([scoped])
    row = evidence.con.execute(
        "SELECT resp_sha256 FROM bx_trocas WHERE id=?", (scoped,)
    ).fetchone()
    blob = evidence.pasta / "blobs" / row["resp_sha256"][:2] / f"{row['resp_sha256']}.bin"
    blob.write_bytes(b"edited response")
    with pytest.raises(ValueError, match="hash"):
        evidence.anexar(finding_id, scoped, role="proof")


def test_poc_text_and_supporting_traffic_do_not_confirm(tmp_path):
    graph, evidence, goal_id, finding_id = _session(tmp_path)
    graph.escopo("allow", "target.example")
    manual = evidence.registrar_troca(
        "GET", "https://target.example/private", {}, "", 200, {}, "response")
    with pytest.raises(ValueError, match="verificador"):
        evidence.anexar(finding_id, manual, role="proof")

    probe = evidence.registrar_troca(
        "GET", "https://target.example/private", {}, "", 200, {}, "response",
        capture_source="active_probe")
    with pytest.raises(ValueError, match="verificador"):
        evidence.anexar(finding_id, probe, role="proof")

    support = evidence.registrar_troca(
        "GET", "https://target.example/private", {}, "", 200, {}, "response")
    evidence.anexar(finding_id, support, role="supporting")

    assert graph.con.execute(
        "SELECT confianca FROM bx_achados WHERE id=?", (finding_id,)
    ).fetchone()[0] == "hipotese"
    assert not graph.prove_goal(goal_id, finding_id, "support is not proof")


def test_goal_proof_rechecks_hashes_and_current_scope(tmp_path):
    graph, evidence, goal_id, finding_id = _session(tmp_path)
    graph.escopo("allow", "target.example")
    traffic_id = evidence.registrar_troca(
        "GET", "https://target.example/private", {}, "", 200, {}, "private record",
        capture_source="active_probe")
    evidence.marcar_provas_verificadas([traffic_id])
    evidence.anexar(finding_id, traffic_id, role="proof")
    assert graph.prove_goal(goal_id, finding_id, "original proof")

    graph.con.execute(
        "UPDATE bx_trocas SET resp_body=? WHERE id=?", (b"changed", traffic_id))
    graph.con.commit()
    assert not graph.prove_goal(goal_id, finding_id, "tampered after binding")
    assert graph.con.execute(
        "SELECT confianca FROM bx_achados WHERE id=?", (finding_id,)
    ).fetchone()[0] == "hipotese"
    assert graph.con.execute(
        "SELECT estado FROM bx_goals WHERE id=?", (goal_id,)
    ).fetchone()[0] == "aberto"


def test_active_probe_persists_the_actual_exchange(tmp_path, monkeypatch):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/check")
                self.end_headers()
                return
            body = b"local probe response"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    db_path = tmp_path / "probe.db"
    monkeypatch.setattr(blackex_evidence_tools, "_db", lambda: str(db_path))
    try:
        response = blackex_evidence_tools._sender_http()(
            f"http://127.0.0.1:{server.server_port}/redirect", "param")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert response.status == 302
    assert response.corpo == ""
    assert response.troca_id > 0
    connection = sqlite3.connect(db_path)
    row = connection.execute(
        "SELECT url, status, resp_body, capture_source FROM bx_trocas WHERE id=?",
        (response.troca_id,),
    ).fetchone()
    connection.close()
    assert row == (
        f"http://127.0.0.1:{server.server_port}/redirect", 302,
        b"", "active_probe")


def test_confirmed_sqli_verifier_proof_can_prove_goal(tmp_path, monkeypatch):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            value = parse_qs(urlsplit(self.path).query).get("id", [""])[0]
            status, body = (500, b"SQL syntax error near quote") if value == "123'" else (
                200, b"item list")
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    db_path = tmp_path / "verified.db"
    monkeypatch.setattr(blackex_evidence_tools, "_db", lambda: str(db_path))
    graph = GrafoBlackex(db_path)
    graph.escopo("allow", "127.0.0.1")
    (goal_id,) = graph.definir_goals(["verify SQL injection"])
    graph.iniciar_engajamento(goal_id, f"http://127.0.0.1:{server.server_port}")
    try:
        result = blackex_evidence_tools._blackex_verify_sqli(
            f"http://127.0.0.1:{server.server_port}/items?id=123", "id", "123")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    verdict = json.loads(result)
    assert verdict["verdicto"] == "confirmed"
    assert verdict["baseline_traffic_ids"]
    assert len(verdict["proof_traffic_ids"]) >= 2
    rows = graph.con.execute(
        "SELECT capture_source FROM bx_trocas WHERE id IN ("
        + ",".join("?" for _ in verdict["proof_traffic_ids"])
        + ")", verdict["proof_traffic_ids"],
    ).fetchall()
    assert {row[0] for row in rows} == {"verified_proof"}

    intent_id = graph.add_intent(goal_id, "verify SQL parameter")
    finding_id = graph.report_finding(
        intent_id, "SQL injection", "high", "sqli", "reproduced quote and repair")
    evidence = LojaEvidencias(db_path, tmp_path / "evidencias")
    for traffic_id in verdict["baseline_traffic_ids"]:
        evidence.anexar(finding_id, traffic_id, role="baseline")
    for traffic_id in verdict["proof_traffic_ids"]:
        evidence.anexar(finding_id, traffic_id, role="proof")
    assert graph.prove_goal(goal_id, finding_id, "verified payload exchange")


@pytest.mark.parametrize("mode,expected", [
    ("vulnerable", "reproduced"), ("fixed", "fixed"), ("blocked", "inconclusive"),
])
def test_retest_records_reproduced_fixed_or_inconclusive(tmp_path, monkeypatch, mode, expected):
    state = {"mode": "vulnerable"}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            value = parse_qs(urlsplit(self.path).query).get("id", [""])[0]
            status, body = (500, b"SQL syntax error") if (
                state["mode"] == "vulnerable" and value == "123'") else (200, b"stable list")
            if state["mode"] == "blocked" and value != "123":
                status, body = 403, b"blocked"
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    db_path = tmp_path / "retest.db"
    monkeypatch.setattr(blackex_evidence_tools, "_db", lambda: str(db_path))
    graph = GrafoBlackex(db_path)
    graph.escopo("allow", "127.0.0.1")
    (goal_id,) = graph.definir_goals(["verify SQL injection"])
    graph.iniciar_engajamento(goal_id, "http://127.0.0.1")
    url = f"http://127.0.0.1:{server.server_port}/items?id=123"
    try:
        initial = json.loads(blackex_evidence_tools._blackex_verify_sqli(url, "id", "123"))
        assert initial["verdicto"] == "confirmed"
        (goal_id,) = graph.definir_goals(["verify SQL injection"])
        graph.iniciar_engajamento(
            goal_id, f"http://127.0.0.1:{server.server_port}")
        intent_id = graph.add_intent(goal_id, "verify SQL parameter")
        finding_id = graph.report_finding(intent_id, "SQL injection", "high", "sqli", "repeat")
        store = LojaEvidencias(db_path, tmp_path / "evidencias")
        for tid in initial["proof_traffic_ids"]:
            store.anexar(finding_id, tid, role="proof")
        state["mode"] = mode
        result = json.loads(blackex_evidence_tools._blackex_retest_finding(
            finding_id, "sqli", url, "id", "123"))
        assert result["success"]
        assert result["verdict"] == expected
        retests = store.retestes(finding_id)
        assert len(retests) == 1 and retests[0]["verdict"] == expected
        from blackex_artex.side_question import Report
        reported = json.loads(Report(store.con).json_report())["achados"][0]
        assert reported["ultimo_reteste"]["verdict"] == expected
        assert store.con.execute(
            "SELECT COUNT(*) FROM bx_evidencias WHERE achado_id=? AND role='proof'",
            (finding_id,),
        ).fetchone()[0] == len(initial["proof_traffic_ids"])
        if expected == "fixed":
            assert len(retests[0]["troca_ids"]) >= 3
            assert store.con.execute(
                "SELECT COUNT(*) FROM bx_trocas WHERE capture_source='verified_retest'"
            ).fetchone()[0] >= 3
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_retest_rejects_a_different_endpoint(tmp_path, monkeypatch):
    db_path = tmp_path / "endpoint.db"
    monkeypatch.setattr(blackex_evidence_tools, "_db", lambda: str(db_path))
    graph = GrafoBlackex(db_path)
    graph.escopo("allow", "target.example")
    (goal_id,) = graph.definir_goals(["verify endpoint"])
    graph.iniciar_engajamento(goal_id, "https://target.example")
    intent_id = graph.add_intent(goal_id, "test endpoint")
    finding_id = graph.report_finding(intent_id, "Finding", "high", "sqli", "repeat")
    evidence = LojaEvidencias(db_path, tmp_path / "evidencias")
    tid = evidence.registrar_troca(
        "GET", "https://target.example/items?id=1&tenant=a&tag=x&tag=y",
        {}, "", 200, {}, "ok",
        capture_source="active_probe")
    evidence.marcar_provas_verificadas([tid])
    evidence.anexar(finding_id, tid, role="proof")
    result = json.loads(blackex_evidence_tools._blackex_retest_finding(
        finding_id, "sqli", "https://target.example/other?id=1", "id", "1"))
    assert not result["success"]
    assert "mesmo endpoint" in result["error"]
    result = json.loads(blackex_evidence_tools._blackex_retest_finding(
        finding_id, "sqli",
        "https://target.example/items?id=1&tenant=b&tag=x&tag=y", "id", "1"))
    assert not result["success"]
    assert "mesmo endpoint" in result["error"]
    result = json.loads(blackex_evidence_tools._blackex_retest_finding(
        finding_id, "sqli",
        "https://target.example/items?id=1&tenant=a&tag=x&tag=y", "other", "1"))
    assert not result["success"]
    assert "mesmo endpoint" in result["error"]


def test_retest_requires_current_scope_before_sending_requests(tmp_path, monkeypatch):
    db_path = tmp_path / "scope.db"
    monkeypatch.setattr(blackex_evidence_tools, "_db", lambda: str(db_path))
    graph = GrafoBlackex(db_path)
    graph.escopo("allow", "target.example")
    (goal_id,) = graph.definir_goals(["verify endpoint"])
    graph.iniciar_engajamento(goal_id, "https://target.example")
    intent_id = graph.add_intent(goal_id, "test endpoint")
    finding_id = graph.report_finding(intent_id, "Finding", "high", "sqli", "repeat")
    evidence = LojaEvidencias(db_path, tmp_path / "evidencias")
    tid = evidence.registrar_troca(
        "GET", "https://target.example/items?id=1", {}, "", 200, {}, "ok",
        capture_source="active_probe")
    evidence.marcar_provas_verificadas([tid])
    evidence.anexar(finding_id, tid, role="proof")
    graph.escopo("deny", "target.example")
    result = json.loads(blackex_evidence_tools._blackex_retest_finding(
        finding_id, "sqli", "https://target.example/items?id=1", "id", "1"))
    assert not result["success"]
    assert "escopo autorizado atual" in result["error"]
    assert graph.con.execute("SELECT COUNT(*) FROM bx_trocas").fetchone()[0] == 1
