"""Grafos do ARTEX adaptados ao Blackex (sqlite, sem servidor).

Asset graph: empresas, escopo e assets observados.
Exploration graph: goals -> intents -> fatos/achados, com linhas de
parentesco (de onde veio) e yields (o que produziu).

Regras do ARTEX preservadas:
- Fato com source=target_response nunca prova um goal (o alvo pode
  ter plantado o conteudo).
- Achado so e confirmado por trafego de prova promovido pelo verifier, íntegro e autorizado.
- Tudo que nao esta no grafo nao existe para o agente.
"""
from __future__ import annotations

import json
import hashlib
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS bx_assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tipo TEXT NOT NULL,            -- subdomain|service|endpoint|cred|fingerprint
  valor TEXT NOT NULL,
  fonte TEXT NOT NULL DEFAULT 'agent',
  criado_em REAL NOT NULL,
  UNIQUE(tipo, valor)
);
CREATE TABLE IF NOT EXISTS bx_escopo (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  regra TEXT NOT NULL,           -- allow/deny
  alvo TEXT NOT NULL,            -- host/porta/dominio concreto (sem deitico)
  UNIQUE(regra, alvo)
);
CREATE TABLE IF NOT EXISTS bx_intents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  goal_id INTEGER,
  titulo TEXT NOT NULL,
  estado TEXT NOT NULL DEFAULT 'aberta',  -- aberta|rodando|done|exhausted|blocked
  pais TEXT NOT NULL DEFAULT '[]',        -- ids de fatos/intents que a geraram
  yields TEXT NOT NULL DEFAULT '[]',      -- ids de fatos/achados que produziu
  resumo TEXT NOT NULL DEFAULT '',
  criado_em REAL NOT NULL,
  not_before REAL
);
CREATE TABLE IF NOT EXISTS bx_fatos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  intent_id INTEGER NOT NULL,
  texto TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'worker',  -- worker|target_response|tool
  criado_em REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS bx_achados (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  intent_id INTEGER NOT NULL,
  titulo TEXT NOT NULL,
  severidade TEXT NOT NULL DEFAULT 'info',
  classe TEXT NOT NULL DEFAULT '',
  confianca TEXT NOT NULL DEFAULT 'hipotese', -- hipotese|confirmado
  poc TEXT NOT NULL DEFAULT '',
  evidencia_json TEXT NOT NULL DEFAULT '{}',
  criado_em REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS bx_steer (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  comando TEXT NOT NULL,
  alvo TEXT NOT NULL DEFAULT '',
  processado INTEGER NOT NULL DEFAULT 0,
  criado_em REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS bx_goals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  texto TEXT NOT NULL,
  estado TEXT NOT NULL DEFAULT 'aberto',  -- aberto|provado
  prova_id INTEGER,
  criado_em REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS bx_engajamentos (
  goal_id INTEGER PRIMARY KEY,
  alvo TEXT NOT NULL DEFAULT '',
  estado TEXT NOT NULL,            -- running|completed|incomplete|stopped|failed|interrupted
  motivo TEXT NOT NULL DEFAULT '',
  iniciado_em REAL NOT NULL,
  finalizado_em REAL,
  daemon_pid INTEGER
);
"""


def _agora() -> float:
    return time.time()


class GrafoBlackex:
    """Um sqlite com os dois grafos; fail-closed: abre em transacao."""

    def __init__(self, caminho: str | Path = ":memory:") -> None:
        self.con = sqlite3.connect(str(caminho), check_same_thread=False)
        self.con.row_factory = sqlite3.Row
        self.con.executescript(_SCHEMA)
        colunas = {row[1] for row in self.con.execute(
            "PRAGMA table_info(bx_engajamentos)")}
        if "daemon_pid" not in colunas:
            self.con.execute(
                "ALTER TABLE bx_engajamentos ADD COLUMN daemon_pid INTEGER")
            self.con.commit()
        colunas_intent = {row[1] for row in self.con.execute(
            "PRAGMA table_info(bx_intents)")}
        if "not_before" not in colunas_intent:
            self.con.execute("ALTER TABLE bx_intents ADD COLUMN not_before REAL")
            self.con.commit()

    # ---------------------------------------------------------------- assets
    def inserir_assets(self, itens: list[tuple[str, str]]) -> list[int]:
        ids = []
        for tipo, valor in itens:
            cur = self.con.execute(
                "INSERT OR IGNORE INTO bx_assets(tipo, valor, criado_em) VALUES(?,?,?)",
                (tipo, valor, _agora()))
            if cur.lastrowid:
                ids.append(cur.lastrowid)
        self.con.commit()
        return ids

    def listar_assets(self) -> list[dict]:
        return [dict(r) for r in self.con.execute(
            "SELECT * FROM bx_assets ORDER BY id")]

    def escopo(self, regra: str, alvo: str) -> None:
        self.con.execute(
            "INSERT OR IGNORE INTO bx_escopo(regra, alvo) VALUES(?,?)", (regra, alvo))
        self.con.commit()

    def permitido(self, alvo: str) -> bool:
        """Fail-closed: sem escopo registrado, nada e permitido."""
        rows = self.con.execute("SELECT regra, alvo FROM bx_escopo").fetchall()
        if not rows:
            return False
        negados = {r["alvo"] for r in rows if r["regra"] == "deny"}
        if alvo in negados or any(alvo.endswith("." + n) for n in negados):
            return False
        permitidos = {r["alvo"] for r in rows if r["regra"] == "allow"}
        return alvo in permitidos or any(alvo.endswith("." + p) for p in permitidos)

    # ----------------------------------------------------------------- goals
    def definir_goals(self, textos: list[str]) -> list[int]:
        ids = []
        for t in textos:
            cur = self.con.execute(
                "INSERT INTO bx_goals(texto, criado_em) VALUES(?,?)", (t, _agora()))
            ids.append(cur.lastrowid)
        self.con.commit()
        return ids

    def goals_abertos(self) -> list[dict]:
        return [dict(r) for r in self.con.execute(
            "SELECT * FROM bx_goals WHERE estado='aberto' ORDER BY id")]

    def iniciar_engajamento(self, goal_id: int, alvo: str) -> None:
        self.con.execute(
            "INSERT INTO bx_engajamentos(goal_id,alvo,estado,motivo,iniciado_em) "
            "VALUES(?,?,'running','',?) ON CONFLICT(goal_id) DO UPDATE SET "
            "alvo=excluded.alvo, estado='running', motivo='', "
            "iniciado_em=excluded.iniciado_em, finalizado_em=NULL, daemon_pid=NULL",
            (goal_id, alvo, _agora()))
        self.con.commit()

    def registrar_daemon(self, goal_id: int, pid: int) -> bool:
        cur = self.con.execute(
            "UPDATE bx_engajamentos SET daemon_pid=CASE WHEN estado='running' "
            "THEN ? ELSE NULL END WHERE goal_id=?", (pid, goal_id))
        self.con.commit()
        return cur.rowcount == 1

    def finalizar_engajamento(self, goal_id: int, estado: str, motivo: str) -> bool:
        if estado not in {"completed", "incomplete", "stopped", "failed", "interrupted"}:
            raise ValueError("estado de engajamento invalido")
        cur = self.con.execute(
            "UPDATE bx_engajamentos SET estado=?, motivo=?, finalizado_em=?, "
            "daemon_pid=NULL WHERE goal_id=?",
            (estado, motivo, _agora(), goal_id))
        self.con.commit()
        return cur.rowcount == 1

    def ultimo_engajamento(self) -> dict | None:
        row = self.con.execute(
            "SELECT * FROM bx_engajamentos ORDER BY iniciado_em DESC, goal_id DESC LIMIT 1"
        ).fetchone()
        return dict(row) if row else None

    # --------------------------------------------------------------- intents
    def add_intent(self, goal_id: int | None, titulo: str,
                   pais: list[int] | None = None,
                   not_before: float | None = None) -> int:
        cur = self.con.execute(
            "INSERT INTO bx_intents(goal_id, titulo, pais, criado_em, not_before) "
            "VALUES(?,?,?,?,?)",
            (goal_id, titulo, json.dumps(pais or []), _agora(), not_before))
        self.con.commit()
        return cur.lastrowid

    def intent_estado(self, intent_id: int, estado: str, resumo: str = "") -> None:
        self.con.execute(
            "UPDATE bx_intents SET estado=?, resumo=? WHERE id=?",
            (estado, resumo, intent_id))
        self.con.commit()

    # ---------------------------------------------------------------- steer
    def pedir_steer(self, comando: str, alvo: str = "") -> int:
        """O operador muda o rumo da tarefa VIVA (steer_work do ARTEX)."""
        cur = self.con.execute(
            "INSERT OR IGNORE INTO bx_steer(comando, alvo, criado_em) VALUES(?,?,?)",
            (comando, alvo, _agora()))
        self.con.commit()
        return cur.lastrowid

    def ler_steer_pendente(self) -> list[dict]:
        rows = self.con.execute(
            "SELECT id, comando, alvo FROM bx_steer WHERE processado=0").fetchall()
        out = [dict(id=r[0], comando=r[1], alvo=r[2]) for r in rows]
        if out:
            self.con.executemany(
                "UPDATE bx_steer SET processado=1 WHERE id=?",
                [(o["id"],) for o in out])
            self.con.commit()
        return out

    # ----------------------------------------------------------------- fatos
    def record_fact(self, intent_id: int, texto: str, source: str = "worker") -> int:
        cur = self.con.execute(
            "INSERT INTO bx_fatos(intent_id, texto, source, criado_em) VALUES(?,?,?,?)",
            (intent_id, texto, source, _agora()))
        self.con.execute(
            "UPDATE bx_intents SET yields=json_insert(yields,'$[#]',?) WHERE id=?",
            (f"fato:{cur.lastrowid}", intent_id))
        self.con.commit()
        return cur.lastrowid

    # --------------------------------------------------------------- achados
    def report_finding(self, intent_id: int, titulo: str, severidade: str,
                       classe: str, poc: str, evidencia: dict | None = None) -> int:
        cur = self.con.execute(
            "INSERT INTO bx_achados(intent_id, titulo, severidade, classe, confianca,"
            " poc, evidencia_json, criado_em) VALUES(?,?,?,?,?,?,?,?)",
            (intent_id, titulo, severidade, classe, "hipotese", poc,
             json.dumps(evidencia or {}), _agora()))
        self.con.execute(
            "UPDATE bx_intents SET yields=json_insert(yields,'$[#]',?) WHERE id=?",
            (f"achado:{cur.lastrowid}", intent_id))
        self.con.commit()
        return cur.lastrowid

    # ------------------------------------------------------------- prove_goal
    def prove_goal(self, goal_id: int, achado_id: int, justificativa: str) -> bool:
        """Regra do ARTEX: so achado CONFIRMADO desta execucao prova um goal.

        Fatos com source=target_response nunca servem de prova.
        """
        ach = self.con.execute(
            "SELECT confianca, intent_id, poc FROM bx_achados WHERE id=?", (achado_id,)).fetchone()
        if (ach is None or ach["confianca"] != "confirmado"
                or not ach["poc"].strip()):
            return False
        engagement = self.con.execute(
            "SELECT alvo FROM bx_engajamentos WHERE goal_id=?", (goal_id,)
        ).fetchone()
        if engagement is None:
            return False
        try:
            provas = self.con.execute(
                "SELECT t.host, t.status, t.req_body, t.resp_body, t.req_sha256, "
                "t.resp_sha256, t.capture_source FROM bx_evidencias e "
                "JOIN bx_trocas t ON t.id=e.troca_id "
                "WHERE e.achado_id=? AND e.role IN ('proof','verification') "
                "AND t.status IS NOT NULL", (achado_id,)).fetchall()
        except sqlite3.OperationalError:
            return False
        from .scope import host_belongs_to_target
        if not any(
            host_belongs_to_target(prova["host"], engagement["alvo"])
            and self._prova_integra(prova)
            for prova in provas
        ):
            self.con.execute(
                "UPDATE bx_achados SET confianca='hipotese' WHERE id=?", (achado_id,))
            self.con.execute(
                "UPDATE bx_goals SET estado='aberto', prova_id=NULL "
                "WHERE id=? AND prova_id=?", (goal_id, achado_id))
            self.con.commit()
            return False
        intent = self.con.execute(
            "SELECT goal_id FROM bx_intents WHERE id=?", (ach["intent_id"],)).fetchone()
        if intent is None or intent["goal_id"] != goal_id:
            return False
        self.con.execute(
            "UPDATE bx_goals SET estado='provado', prova_id=? WHERE id=?",
            (achado_id, goal_id))
        self.con.commit()
        return True

    def _prova_integra(self, prova: sqlite3.Row) -> bool:
        try:
            status = int(prova["status"])
        except (TypeError, ValueError):
            return False
        if (prova["capture_source"] != "verified_proof"
                or not self.permitido(prova["host"])
                or not 100 <= status <= 599):
            return False
        try:
            return all(
                hashlib.sha256(bytes(prova[body] or b"")).hexdigest() == prova[sha]
                for body, sha in (("req_body", "req_sha256"),
                                  ("resp_body", "resp_sha256"))
            )
        except (TypeError, ValueError):
            return False

    # ------------------------------------------------------------- overview
    def overview(self) -> dict:
        return {
            "assets": self.listar_assets(),
            "goals": [dict(r) for r in self.con.execute("SELECT * FROM bx_goals")],
            "intents": [dict(r) for r in self.con.execute(
                "SELECT * FROM bx_intents ORDER BY id DESC LIMIT 50")],
            "fatos": [dict(r) for r in self.con.execute(
                "SELECT * FROM bx_fatos ORDER BY id DESC LIMIT 50")],
            "achados": [dict(r) for r in self.con.execute(
                "SELECT * FROM bx_achados ORDER BY id DESC LIMIT 50")],
        }


# aliases no vocabulario do ARTEX
GrafoAssets = GrafoBlackex
GrafoExploracao = GrafoBlackex


@dataclass
class Intent:
    id: int
    titulo: str
    estado: str = "aberta"
    pais: list[int] = field(default_factory=list)


@dataclass
class Fato:
    id: int
    intent_id: int
    texto: str
    source: str = "worker"


@dataclass
class Achado:
    id: int
    intent_id: int
    titulo: str
    severidade: str = "info"
    classe: str = ""
    confianca: str = "hipotese"
