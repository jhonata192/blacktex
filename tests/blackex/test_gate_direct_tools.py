import json
import builtins

import pytest

from blackex_artex import gate
from blackex_artex.grafo import GrafoBlackex
from blackex_artex import probes
from tools import blackex_toolset
from tools import blackex_evidence_tools
from tools import blackex_exploit_tools
from tools.calls import handle_function_call


@pytest.mark.parametrize("tool_name,args", [
    ("blackex_nuclei_scan", {"alvo": "https://blocked.example/app"}),
    ("blackex_ataque", {
        "alvo": "https://blocked.example/app", "classe": "union_sql"}),
    ("blackex_ataque_custom", {
        "alvo": "https://blocked.example/app",
        "requests": [{"metodo": "GET", "path": "/admin"}]}),
])
def test_direct_scanner_handlers_reject_denied_url_hosts(tmp_path, monkeypatch,
                                                         tool_name, args):
    db_path = tmp_path / "engagement.db"
    graph = GrafoBlackex(db_path)
    graph.escopo("deny", "blocked.example")
    monkeypatch.setattr(blackex_exploit_tools, "_db", lambda: str(db_path))
    monkeypatch.setattr(gate, "_db", lambda: str(db_path))

    result = json.loads(getattr(blackex_exploit_tools, tool_name)(args))

    assert result["success"] is False
    assert "deny" in result["error"]


def test_http_probe_sender_checks_deny_before_opening_connection(tmp_path,
                                                                monkeypatch):
    import urllib.request

    db_path = tmp_path / "engagement.db"
    graph = GrafoBlackex(db_path)
    graph.escopo("deny", "blocked.example")
    monkeypatch.setattr(gate, "_db", lambda: str(db_path))
    monkeypatch.setattr(blackex_evidence_tools, "_db", lambda: str(db_path))
    opened = []

    class Opener:
        def open(self, *_args, **_kwargs):
            opened.append(True)
            raise AssertionError("denied URL reached urllib")

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_args: Opener())
    response = blackex_evidence_tools._sender_http()(
        "https://blocked.example/private?id=1", "param")

    assert response.status == 0
    assert "deny" in response.erro
    assert not opened


def test_scope_tool_canonicalizes_url_before_gate_lookup(tmp_path, monkeypatch):
    db_path = tmp_path / "engagement.db"
    graph = GrafoBlackex(db_path)
    graph.definir_goals(["verify target"])
    runtime = type("Runtime", (), {"grafo": graph})()
    monkeypatch.setattr(blackex_toolset, "_runtime", lambda: runtime)
    monkeypatch.setattr(gate, "_db", lambda: str(db_path))

    result = json.loads(blackex_toolset.blackex_scope(
        "deny", "https://blocked.example:8443/admin"))

    assert result == {"success": True, "regra": "deny", "alvo": "blocked.example"}
    refusal = gate.gate("blackex_raw_http", {"url": "https://blocked.example/"})
    assert refusal is not None and "deny" in refusal


def test_missing_gate_blocks_blackex_tools_before_dispatch(monkeypatch):
    real_import = builtins.__import__

    def fail_gate(name, *args, **kwargs):
        if name == "blackex_artex.gate":
            raise ImportError("simulated gate load failure")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fail_gate)
    result = handle_function_call(
        "blackex_overview", {}, skip_pre_tool_call_hook=True)
    terminal_result = handle_function_call(
        "terminal", {"command": "echo safe"}, skip_pre_tool_call_hook=True)

    assert "Blackex gate indisponível" in result
    assert "Blackex gate indisponível" in terminal_result


def test_sqli_probe_preserves_repeated_unselected_query_parameters(monkeypatch):
    import tempfile
    from pathlib import Path

    db_path = Path(tempfile.mkdtemp()) / "engagement.db"
    graph = GrafoBlackex(db_path)
    (goal_id,) = graph.definir_goals(["verify target"])
    graph.iniciar_engajamento(goal_id, "https://target.example")
    monkeypatch.setattr(blackex_evidence_tools, "_db", lambda: str(db_path))
    sent_urls = []

    def sender(url, _place):
        sent_urls.append(url)
        return probes.Resposta(200, "ok")

    def verifier(send, _value, max_requests):
        send("2", "param")
        return probes.Veredito("not_detected")

    monkeypatch.setattr(blackex_evidence_tools, "_sender_http",
                        lambda: sender)
    monkeypatch.setattr(probes, "verify_sqli", verifier)

    result = json.loads(blackex_evidence_tools._blackex_verify_sqli(
        "https://target.example/items?tag=a&tag=b&id=1", "id", "1"))

    assert result["verdicto"] == "not_detected"
    from urllib.parse import parse_qsl, urlsplit
    assert parse_qsl(urlsplit(sent_urls[0]).query, keep_blank_values=True) == [
        ("tag", "a"), ("tag", "b"), ("id", "2")]


def test_sqli_probe_rejects_ambiguous_test_parameter(monkeypatch):
    import tempfile
    from pathlib import Path

    db_path = Path(tempfile.mkdtemp()) / "engagement.db"
    graph = GrafoBlackex(db_path)
    (goal_id,) = graph.definir_goals(["verify target"])
    graph.iniciar_engajamento(goal_id, "https://target.example")
    monkeypatch.setattr(blackex_evidence_tools, "_db", lambda: str(db_path))
    sends = []

    def verifier(send, _value, max_requests):
        send("2", "param")
        return probes.Veredito("not_detected")

    monkeypatch.setattr(blackex_evidence_tools, "_sender_http",
                        lambda: lambda url, _place: sends.append(url))
    monkeypatch.setattr(probes, "verify_sqli", verifier)

    result = json.loads(blackex_evidence_tools._blackex_verify_sqli(
        "https://target.example/items?id=1&id=2", "id", "1"))

    assert result["success"] is False
    assert "aparece mais de uma vez" in result["error"]
    assert not sends


def test_sqli_probe_rejects_host_outside_active_engagement(monkeypatch, tmp_path):
    db_path = tmp_path / "engagement.db"
    graph = GrafoBlackex(db_path)
    (goal_id,) = graph.definir_goals(["verify target"])
    graph.iniciar_engajamento(goal_id, "https://target.example")
    monkeypatch.setattr(blackex_evidence_tools, "_db", lambda: str(db_path))
    sends = []
    monkeypatch.setattr(blackex_evidence_tools, "_sender_http",
                        lambda: lambda url, _place: sends.append(url))

    result = json.loads(blackex_evidence_tools._blackex_verify_sqli(
        "https://other.example/items?id=1", "id", "1"))

    assert result["success"] is False
    assert "não corresponde" in result["error"]
    assert not sends
