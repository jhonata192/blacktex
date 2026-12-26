from __future__ import annotations

import json
from datetime import datetime

import pytest

from blackex_artex.integracao import BlackexRuntime
from tools import blackex_toolset


def test_add_intent_parses_rfc3339_and_stores_utc_timestamp(monkeypatch):
    runtime = BlackexRuntime(":memory:")
    monkeypatch.setattr(blackex_toolset, "_RUNTIME", runtime)
    (goal_id,) = runtime.grafo.definir_goals(["maintenance window"])
    timestamp = "2030-01-02T03:04:05+02:00"

    result = json.loads(blackex_toolset.blackex_add_intent(
        goal_id, "explore after window", timestamp))

    assert result["intent_id"] > 0
    stored = runtime.grafo.overview()["intents"][0]["not_before"]
    assert stored == datetime.fromisoformat(timestamp).timestamp()


@pytest.mark.parametrize("timestamp", [
    "2030-01-02T03:04:05", "20300102T030405+0200", "bad",
])
def test_add_intent_rejects_not_before_without_rfc3339_timezone(monkeypatch, timestamp):
    runtime = BlackexRuntime(":memory:")
    monkeypatch.setattr(blackex_toolset, "_RUNTIME", runtime)
    (goal_id,) = runtime.grafo.definir_goals(["maintenance window"])

    result = json.loads(blackex_toolset.blackex_add_intent(
        goal_id, "explore after window", timestamp))

    assert result["success"] is False
    assert "RFC3339" in result["error"] or "timezone" in result["error"]
    assert runtime.grafo.overview()["intents"] == []
