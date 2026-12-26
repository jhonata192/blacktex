import json
import sqlite3
import subprocess
from pathlib import Path
from types import SimpleNamespace

from blackex_constants import reset_blackex_home_override, set_blackex_home_override
from tools import blackex_engagement_tools
from tools import blackex_toolset
from tools.calls import handle_function_call


def test_start_engagement_pins_child_to_served_profile(tmp_path, monkeypatch):
    home = tmp_path / "served-profile"
    home.mkdir()
    captured = {}

    class Process:
        pid = 12345

    def popen(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return Process()

    monkeypatch.setattr("tools.blackex_engagement_tools.spawn_owned", popen)
    monkeypatch.setattr(blackex_toolset, "_RUNTIME", None)
    token = set_blackex_home_override(home)
    try:
        assert Path(blackex_toolset._caminho_db()) == home / "blackex_grafos.db"
        runtime = blackex_toolset._runtime()
        assert Path(runtime.grafo.con.execute(
            "PRAGMA database_list").fetchone()[2]) == home / "blackex_grafos.db"
        result = json.loads(handle_function_call(
            "blackex_start_engagement",
            {"alvo": "https://api.example/v1", "objetivo": "mapear API"},
            skip_pre_tool_call_hook=True,
        ))
    finally:
        reset_blackex_home_override(token)

    assert result["success"] is True, result
    assert any(goal["id"] == result["goal_id"]
               for goal in runtime.grafo.overview()["goals"])
    engagement = runtime.grafo.ultimo_engajamento()
    assert engagement["goal_id"] == result["goal_id"]
    assert engagement["estado"] == "running"
    assert engagement["daemon_pid"] == result["daemon_pid"]
    assert Path(captured["command"][4]) == home / "blackex_grafos.db"
    assert captured["command"][-1] == "https://api.example/v1"
    assert captured["kwargs"]["env"]["BLACKEX_HOME"] == str(home)
    assert int(captured["command"][3]) == result["goal_id"]
    assert captured["command"][4].startswith(str(home))
    scope_hosts = [row[0] for row in runtime.grafo.con.execute(
        "SELECT alvo FROM bx_escopo WHERE regra='allow'")]
    assert "api.example" in scope_hosts
    assert "https://api.example/v1" not in scope_hosts

    stop_token = set_blackex_home_override(home)
    try:
        stop = json.loads(handle_function_call(
            "blackex_engagement_stop", {}, skip_pre_tool_call_hook=True))
    finally:
        reset_blackex_home_override(stop_token)
    assert stop["parada_solicitada"] is True, stop
    assert runtime.grafo.con.execute(
        "SELECT comando FROM bx_steer ORDER BY id DESC LIMIT 1"
    ).fetchone()[0] == "parar"

    runtime.grafo.finalizar_engajamento(
        result["goal_id"], "incomplete", "budget exhausted before proof")
    monkeypatch.setattr(subprocess, "run", lambda *_args, **_kwargs:
                        SimpleNamespace(returncode=1))
    status_token = set_blackex_home_override(home)
    try:
        status = json.loads(handle_function_call(
            "blackex_engagement_status", {}, skip_pre_tool_call_hook=True))
    finally:
        reset_blackex_home_override(status_token)
    assert status["rodando"] is False
    assert status["engajamento"]["estado"] == "incomplete"
    assert status["engajamento"]["motivo"] == "budget exhausted before proof"


def test_start_engagement_stops_child_if_daemon_pid_recording_fails(tmp_path, monkeypatch):
    home = tmp_path / "served-profile"
    home.mkdir()
    captured = {}

    class Process:
        pid = 12346

        def terminate(self):
            captured["terminated"] = True

        def wait(self, timeout=None):
            captured["waited"] = timeout

    def popen(_command, **_kwargs):
        return Process()

    def fail_pid_recording(*_args):
        raise OSError("daemon pid storage unavailable")

    monkeypatch.setattr("tools.blackex_engagement_tools.spawn_owned", popen)
    monkeypatch.setattr(
        "blackex_artex.grafo.GrafoBlackex.registrar_daemon", fail_pid_recording)
    monkeypatch.setattr(blackex_toolset, "_RUNTIME", None)
    token = set_blackex_home_override(home)
    try:
        result = json.loads(handle_function_call(
            "blackex_start_engagement",
            {"alvo": "https://api.example/v1", "objetivo": "mapear API"},
            skip_pre_tool_call_hook=True,
        ))
        runtime = blackex_toolset._runtime()
    finally:
        reset_blackex_home_override(token)

    assert result["success"] is False, result
    assert "daemon pid storage unavailable" in result["error"]
    assert captured == {"terminated": True, "waited": 5}
    engagement = runtime.grafo.ultimo_engajamento()
    assert engagement["estado"] == "failed"


def test_engagement_daemon_pids_are_stored_per_goal(tmp_path, monkeypatch):
    home = tmp_path / "served-profile"
    home.mkdir()
    next_pid = iter((12351, 12352))

    class Process:
        def __init__(self, pid):
            self.pid = pid

    monkeypatch.setattr(
        "tools.blackex_engagement_tools.spawn_owned",
        lambda *_args, **_kwargs: Process(next(next_pid)))
    monkeypatch.setattr(blackex_toolset, "_RUNTIME", None)
    token = set_blackex_home_override(home)
    try:
        starts = [json.loads(handle_function_call(
            "blackex_start_engagement",
            {"alvo": f"https://api{i}.example/v1", "objetivo": f"mapear API {i}"},
            skip_pre_tool_call_hook=True,
        )) for i in range(2)]
        runtime = blackex_toolset._runtime()
    finally:
        reset_blackex_home_override(token)

    assert [start["daemon_pid"] for start in starts] == [12351, 12352]
    rows = runtime.grafo.con.execute(
        "SELECT goal_id, daemon_pid FROM bx_engajamentos ORDER BY goal_id"
    ).fetchall()
    assert [(row["goal_id"], row["daemon_pid"]) for row in rows] == [
        (starts[0]["goal_id"], 12351),
        (starts[1]["goal_id"], 12352),
    ]


def test_legacy_engagement_table_migrates_daemon_pid(tmp_path):
    from blackex_artex.grafo import GrafoBlackex

    db = tmp_path / "legacy.db"
    with sqlite3.connect(db) as con:
        con.execute("""
            CREATE TABLE bx_engajamentos (
                goal_id INTEGER PRIMARY KEY,
                alvo TEXT NOT NULL DEFAULT '',
                estado TEXT NOT NULL,
                motivo TEXT NOT NULL DEFAULT '',
                iniciado_em REAL NOT NULL,
                finalizado_em REAL
            )
        """)

    graph = GrafoBlackex(db)
    (goal_id,) = graph.definir_goals(["mapear API"])
    graph.iniciar_engajamento(goal_id, "https://api.example")
    assert graph.registrar_daemon(goal_id, 12353)
    assert graph.ultimo_engajamento()["daemon_pid"] == 12353
    graph.finalizar_engajamento(goal_id, "completed", "goal proven")
    assert graph.registrar_daemon(goal_id, 12354)
    assert graph.ultimo_engajamento()["daemon_pid"] is None
