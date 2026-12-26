"""Side question (ARTEX) e relatorio no Blackex.

Side question: o agente pode pedir ao operador uma resposta no meio do
run; o intent fica suspenso ate a resposta chegar (fila + get/pedido).
Report: entregaveis markdown/csv/json/SARIF dos achados do grafo.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from typing import Any


class PerguntaPendente:
    """Uma pergunta do agente ao operador, com janela de resposta."""

    def __init__(self, id: int, pergunta: str, intent_id: int | None,
                 criado_em: float, resposta: str | None = None) -> None:
        self.id = id
        self.pergunta = pergunta
        self.intent_id = intent_id
        self.criado_em = criado_em
        self.resposta = resposta


class SideQuestion:
    """Fila em sqlite; intent suspenso ate responder/tiempo expirar."""

    def __init__(self, db_path: str) -> None:
        self.con = sqlite3.connect(str(db_path), check_same_thread=False)
        self.con.row_factory = sqlite3.Row
        self.con.executescript("""
CREATE TABLE IF NOT EXISTS bx_perguntas (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  pergunta TEXT NOT NULL,
  intent_id INTEGER,
  resposta TEXT,
  criado_em REAL NOT NULL,
  respondida_em REAL
);""")
        self._lock = threading.Lock()

    def perguntar(self, pergunta: str, intent_id: int | None = None,
                  timeout_s: float = 300.0) -> str | None:
        """Registra e espera a resposta. Devolve a resposta ou None (timeout)."""
        cur = self.con.execute(
            "INSERT INTO bx_perguntas(pergunta, intent_id, criado_em) VALUES(?,?,?)",
            (pergunta, intent_id, time.time()))
        self.con.commit()
        pid = cur.lastrowid
        fim = time.time() + timeout_s
        while time.time() < fim:
            r = self.con.execute(
                "SELECT resposta FROM bx_perguntas WHERE id=? AND resposta IS NOT NULL",
                (pid,)).fetchone()
            if r is not None:
                return r["resposta"]
            time.sleep(0.5)
        return None

    def responder(self, id: int, resposta: str) -> bool:
        with self._lock:
            cur = self.con.execute(
                "UPDATE bx_perguntas SET resposta=?, respondida_em=? WHERE id=?",
                (resposta, time.time(), id))
            self.con.commit()
            return cur.rowcount > 0

    def pendentes(self) -> list[dict]:
        return [dict(r) for r in self.con.execute(
            "SELECT * FROM bx_perguntas WHERE resposta IS NULL ORDER BY id")]


class Report:
    """Entregaveis dos achados em formatos humanos e de integração."""

    def __init__(self, con: sqlite3.Connection) -> None:
        self.con = con

    def _achados(self) -> list[dict]:
        findings = [dict(r) for r in self.con.execute(
            "SELECT * FROM bx_achados ORDER BY id")]
        evidencias: dict[int, list[dict]] = {}
        try:
            rows = self.con.execute(
                "SELECT e.achado_id, e.troca_id, e.role, e.nota, t.metodo, t.host, t.status "
                "FROM bx_evidencias e JOIN bx_trocas t ON t.id=e.troca_id "
                "ORDER BY e.id").fetchall()
            for row in rows:
                evidencias.setdefault(row["achado_id"], []).append({
                    "traffic_id": row["troca_id"], "role": row["role"],
                    "method": row["metodo"], "host": row["host"],
                    "status": row["status"], "note": row["nota"],
                })
        except sqlite3.OperationalError:
            pass
        try:
            for finding in findings:
                finding["evidencias"] = evidencias.get(finding["id"], [])
                finding["ultimo_reteste"] = self.con.execute(
                    "SELECT id,verdict,verifier,motivo,criado_em FROM bx_retestes "
                    "WHERE achado_id=? ORDER BY id DESC LIMIT 1",
                    (finding["id"],)).fetchone()
                if finding["ultimo_reteste"] is not None:
                    finding["ultimo_reteste"] = dict(finding["ultimo_reteste"])
        except sqlite3.OperationalError:
            for finding in findings:
                finding.setdefault("evidencias", evidencias.get(finding["id"], []))
        return findings

    def _overview(self) -> dict:
        try:
            goals = [dict(r) for r in self.con.execute(
                "SELECT id, texto, estado FROM bx_goals")]
        except Exception:
            goals = []
        try:
            engagement_row = self.con.execute(
                "SELECT goal_id, alvo, estado, motivo, iniciado_em, finalizado_em "
                "FROM bx_engajamentos ORDER BY iniciado_em DESC, goal_id DESC LIMIT 1"
            ).fetchone()
            engagement = dict(engagement_row) if engagement_row else None
        except sqlite3.OperationalError:
            engagement = None
        return {"goals": goals, "engajamento": engagement}

    def _trocas(self) -> int:
        try:
            return self.con.execute("SELECT COUNT(*) FROM bx_trocas").fetchone()[0]
        except Exception:
            return 0

    def markdown(self) -> str:
        ach = self._achados()
        ov = self._overview()
        linhas = ["# Relatório Blackex", ""]
        engagement = ov.get("engajamento")
        if engagement:
            linhas.extend([
                "## Execução",
                f"- Estado: {engagement['estado']}",
                f"- Motivo: {engagement['motivo'] or '-'}",
                "",
            ])
        # sumario executivo (o padrao do report/ do ARTEX)
        provados = [g for g in ov.get("goals", []) if g["estado"] == "provado"]
        abertos = [g for g in ov.get("goals", []) if g["estado"] == "aberto"]
        confirmados = [a for a in ach if a["confianca"] == "confirmado"]
        hipoteses = [a for a in ach if a["confianca"] == "hipotese"]
        linhas.append("## Sumário executivo")
        linhas.append(f"- Goals provados: {len(provados)} | abertos: {len(abertos)}")
        linhas.append(f"- Achados confirmados: {len(confirmados)} | hipóteses: {len(hipoteses)}")
        linhas.append(f"- Trocas com evidência: {self._trocas()}")
        linhas.append("")
        if not ach:
            if engagement and engagement["estado"] == "completed":
                linhas.append("Nenhum achado registrado; execução concluída.")
            elif engagement:
                linhas.append(
                    "Nenhum achado registrado; execução não conclusiva "
                    f"({engagement['estado']}: {engagement['motivo'] or 'sem motivo'}).")
            else:
                linhas.append(
                    "Nenhum achado registrado; estado da execução não registrado, "
                    "portanto o resultado é inconclusivo.")
            return "\n".join(linhas)
        # matriz por severidade
        linhas.append("## Matriz de achados")
        ordem = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        for a in sorted(ach, key=lambda x: ordem.get(str(x["severidade"]).lower(), 5)):
            linhas.append(f"### [{str(a['severidade']).upper()}] {a['titulo']}")
            linhas.append(f"- classe: {a['classe'] or '-'} | confiança: {a['confianca']}")
            if a.get("evidencias"):
                refs = "; ".join(
                    f"#{e['traffic_id']} {e['role']} {e['method']} {e['host']} HTTP {e['status']}"
                    for e in a["evidencias"])
                linhas.append(f"- tráfego vinculado: {refs}")
            else:
                linhas.append("- tráfego vinculado: nenhum")
            if a.get("ultimo_reteste"):
                linhas.append(f"- último reteste: {a['ultimo_reteste']['verdict']}")
            if a["poc"]:
                linhas.append(f"- PoC: `{str(a['poc'])[:400]}`")
            linhas.append(f"- Remediação: aplicar o fix correspondente à classe "
                          f"({a['classe'] or 'especificar'}); revalidar após o patch")
            linhas.append("")
        return "\n".join(linhas)

    def json_report(self) -> str:
        overview = self._overview()
        return json.dumps({"engajamento": overview["engajamento"],
                           "goals": overview["goals"],
                           "achados": self._achados()},
                          ensure_ascii=False, indent=2, default=str)

    def sarif_report(self) -> str:
        """Export confirmed findings and hypotheses as SARIF 2.1.0 results."""
        severity_levels = {
            "critical": ("error", "9.5"),
            "high": ("error", "8.0"),
            "medium": ("warning", "5.5"),
            "low": ("note", "3.0"),
            "info": ("note", "1.0"),
        }
        rules: dict[str, dict[str, object]] = {}
        results = []
        for finding in self._achados():
            severity = str(finding["severidade"]).lower()
            level, score = severity_levels.get(severity, ("note", "1.0"))
            category = str(finding["classe"] or "security-finding")
            base_rule_id = re.sub(r"[^A-Za-z0-9._-]+", "-", category).strip("-")
            base_rule_id = base_rule_id or "security-finding"
            rule_id = f"{base_rule_id}-{severity}"
            rules.setdefault(rule_id, {
                "id": rule_id,
                "name": category,
                "shortDescription": {"text": category},
                "properties": {"security-severity": score, "tags": ["security"]},
            })
            title = str(finding["titulo"])
            results.append({
                "ruleId": rule_id,
                "level": level,
                "kind": "fail" if finding["confianca"] == "confirmado" else "open",
                "message": {"text": title},
                "locations": [{"logicalLocations": [{
                    "name": title,
                    "fullyQualifiedName": category,
                }]}],
                "properties": {
                    "severity": severity,
                    "confidence": finding["confianca"],
                    "proof": finding["poc"],
                    "evidence": json.loads(finding["evidencia_json"] or "{}"),
                    "trafficEvidence": finding.get("evidencias", []),
                    "latestRetest": finding.get("ultimo_reteste"),
                },
            })
        document = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": "Blacktex",
                    "rules": list(rules.values()),
                }},
                "properties": {"engagement": self._overview()["engajamento"]},
                "results": results,
            }],
        }
        return json.dumps(document, ensure_ascii=False, indent=2)

    def csv_report(self) -> str:
        import csv, io
        ach = self._achados()
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["record_type", "id", "intent_id", "titulo", "severidade", "classe",
                    "confianca", "poc", "traffic_evidence", "ultimo_reteste",
                    "engagement_status", "engagement_reason"])
        engagement = self._overview().get("engajamento") or {}
        if not ach and engagement:
            w.writerow(["engagement"] + [""] * 9 + [
                engagement.get("estado", ""), engagement.get("motivo", "")])
        for a in ach:
            traffic_evidence = ";".join(
                f"{item['traffic_id']}:{item['role']}:{item['method']}:{item['host']}:{item['status']}"
                for item in a.get("evidencias", []))
            w.writerow(["finding", a["id"], a["intent_id"], a["titulo"], a["severidade"],
                        a["classe"], a["confianca"], a["poc"], traffic_evidence,
                        (a.get("ultimo_reteste") or {}).get("verdict", ""),
                        engagement.get("estado", ""), engagement.get("motivo", "")])
        return out.getvalue()
