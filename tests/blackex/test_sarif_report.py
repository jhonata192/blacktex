import json

from blackex_artex.grafo import GrafoBlackex
from blackex_artex.side_question import Report


def test_sarif_report_keeps_confirmed_and_open_findings_distinct(tmp_path):
    from blackex_artex.evidencias import LojaEvidencias

    db_path = tmp_path / "graph.db"
    graph = GrafoBlackex(db_path)
    graph.escopo("allow", "example.test")
    (goal_id,) = graph.definir_goals(["assess target"])
    graph.iniciar_engajamento(goal_id, "https://example.test")
    graph.finalizar_engajamento(goal_id, "incomplete", "budget exhausted before proof")
    intent_id = graph.add_intent(goal_id, "test authentication")
    confirmed_id = graph.report_finding(
        intent_id, "Authentication bypass", "critical", "auth-bypass", "reproduced")
    open_id = graph.report_finding(
        intent_id, "Possible access control issue", "medium", "idor", "static trace")
    assert graph.con.execute(
        "SELECT confianca FROM bx_achados WHERE id=?", (open_id,)
    ).fetchone()[0] == "hipotese"
    evidence = LojaEvidencias(db_path, tmp_path / "evidence")
    traffic_id = evidence.registrar_troca(
        "GET", "https://example.test/private", {}, "", 200, {}, "sensitive data",
        capture_source="active_probe")
    evidence.marcar_provas_verificadas([traffic_id])
    evidence.anexar(confirmed_id, traffic_id, "reproduced response", role="proof")
    evidence.registrar_reteste(
        confirmed_id, "reproduced", "sqli", "still reproducible", [traffic_id])

    report = Report(graph.con)
    document = json.loads(report.sarif_report())
    run = document["runs"][0]
    results = {item["message"]["text"]: item for item in run["results"]}

    assert document["version"] == "2.1.0"
    assert run["tool"]["driver"]["name"] == "Blacktex"
    assert run["properties"]["engagement"]["estado"] == "incomplete"
    assert results["Authentication bypass"]["kind"] == "fail"
    assert results["Authentication bypass"]["level"] == "error"
    assert results["Authentication bypass"]["properties"]["proof"] == "reproduced"
    assert results["Authentication bypass"]["properties"]["latestRetest"]["verdict"] == "reproduced"
    traffic_evidence = results["Authentication bypass"]["properties"]["trafficEvidence"]
    assert traffic_evidence == [{
        "traffic_id": traffic_id, "role": "proof", "method": "GET",
        "host": "example.test", "status": 200, "note": "reproduced response",
    }]
    json_findings = json.loads(report.json_report())["achados"]
    assert json_findings[0]["evidencias"] == traffic_evidence
    json_report = json.loads(report.json_report())
    assert json_report["engajamento"]["motivo"] == "budget exhausted before proof"
    assert "budget exhausted before proof" in report.markdown()
    assert str(traffic_id) in report.csv_report().splitlines()[1]
    assert "reproduced" in report.csv_report().splitlines()[1]
    assert results["Possible access control issue"]["kind"] == "open"
    assert results["Possible access control issue"]["level"] == "warning"
    assert {rule["id"] for rule in run["tool"]["driver"]["rules"]} == {
        "auth-bypass-critical", "idor-medium"
    }


def test_sarif_report_with_no_findings_is_valid_empty_run():
    graph = GrafoBlackex()

    report = Report(graph.con)
    document = json.loads(report.sarif_report())
    run = document["runs"][0]

    assert document["version"] == "2.1.0"
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []
    assert run["properties"]["engagement"] is None
    assert "estado da execução não registrado" in report.markdown()


def test_empty_findings_with_incomplete_execution_stays_inconclusive():
    graph = GrafoBlackex()
    (goal_id,) = graph.definir_goals(["assess target"])
    graph.iniciar_engajamento(goal_id, "https://example.test")
    graph.finalizar_engajamento(goal_id, "incomplete", "budget exhausted")
    report = Report(graph.con)

    assert "execução não conclusiva" in report.markdown()
    assert "resultado negativo válido" not in report.markdown()
    csv_rows = report.csv_report().splitlines()
    assert csv_rows[1].startswith("engagement,")
    document = json.loads(report.sarif_report())
    assert document["runs"][0]["results"] == []
    assert document["runs"][0]["properties"]["engagement"]["estado"] == "incomplete"
    json_document = json.loads(report.json_report())
    assert json_document["achados"] == []
    assert json_document["engajamento"]["estado"] == "incomplete"
