"""Loja de evidencias do ARTEX no Blackex.

Cada troca HTTP capturada vira evidencia: request/response com hash
SHA-256 dos corpos, guardado em disco (blobs/) e indexado no grafo.
Um achado so e valido se apontar evidencias; o verifier re-lê as
evidencias, nao a analise do worker.

Esquema das tabelas adicionais no mesmo sqlite do grafo:
- bx_trocas: request/response capturados (metodo, url, headers, corpo,
  status, latencia)
- bx_evidencias: troca(s) anexadas a um achado, com hash
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit

_SCHEMA_EXTRA = """
CREATE TABLE IF NOT EXISTS bx_trocas (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  metodo TEXT NOT NULL,
  url TEXT NOT NULL,
  host TEXT NOT NULL,
  req_headers TEXT NOT NULL DEFAULT '{}',
  req_body BLOB,
  status INTEGER,
  resp_headers TEXT NOT NULL DEFAULT '{}',
  resp_body BLOB,
  latencia_ms REAL,
  req_sha256 TEXT NOT NULL,
  resp_sha256 TEXT NOT NULL,
  criado_em REAL NOT NULL,
  capture_source TEXT NOT NULL DEFAULT 'manual'
);
CREATE INDEX IF NOT EXISTS idx_trocas_host ON bx_trocas(host, criado_em);
CREATE INDEX IF NOT EXISTS idx_trocas_url ON bx_trocas(url);
"""


class LojaEvidencias:
    """Guarda trocas capturadas e liga achados a elas (por hash)."""

    def __init__(self, db_path: str | Path, pasta: str | Path) -> None:
        self.pasta = Path(pasta)
        (self.pasta / "blobs").mkdir(parents=True, exist_ok=True)
        self.con = sqlite3.connect(str(db_path))
        self.con.row_factory = sqlite3.Row
        self.con.executescript(_SCHEMA_EXTRA)
        columns = {row[1] for row in self.con.execute("PRAGMA table_info(bx_trocas)")}
        if "capture_source" not in columns:
            self.con.execute(
                "ALTER TABLE bx_trocas ADD COLUMN capture_source TEXT NOT NULL DEFAULT 'manual'")
        self.con.executescript("""
CREATE TABLE IF NOT EXISTS bx_achados (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  intent_id INTEGER NOT NULL,
  titulo TEXT NOT NULL,
  severidade TEXT NOT NULL DEFAULT 'info',
  classe TEXT NOT NULL DEFAULT '',
  confianca TEXT NOT NULL DEFAULT 'hipotese',
  poc TEXT NOT NULL DEFAULT '',
  evidencia_json TEXT NOT NULL DEFAULT '{}',
  criado_em REAL NOT NULL
);""")
        self.con.execute(
            "CREATE TABLE IF NOT EXISTS bx_evidencias ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "achado_id INTEGER NOT NULL, troca_id INTEGER NOT NULL,"
            "role TEXT NOT NULL DEFAULT 'supporting',"
            "nota TEXT NOT NULL DEFAULT '', criado_em REAL NOT NULL)")
        self.con.executescript("""
CREATE TABLE IF NOT EXISTS bx_retestes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  achado_id INTEGER NOT NULL,
  verdict TEXT NOT NULL CHECK(verdict IN ('reproduced','fixed','inconclusive')),
  verifier TEXT NOT NULL,
  motivo TEXT NOT NULL DEFAULT '',
  criado_em REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS bx_reteste_trocas (
  reteste_id INTEGER NOT NULL,
  troca_id INTEGER NOT NULL,
  role TEXT NOT NULL,
  PRIMARY KEY(reteste_id, troca_id)
);
CREATE INDEX IF NOT EXISTS idx_retestes_achado ON bx_retestes(achado_id, id);
""")
        columns = {row[1] for row in self.con.execute("PRAGMA table_info(bx_evidencias)")}
        if "role" not in columns:
            self.con.execute(
                "ALTER TABLE bx_evidencias ADD COLUMN role TEXT NOT NULL DEFAULT 'supporting'")
        self.con.commit()

    # ---------------------------------------------------------------- captura
    def registrar_troca(self, metodo: str, url: str, req_headers: dict,
                        req_body: bytes | str, status: int,
                        resp_headers: dict, resp_body: bytes | str,
                        latencia_ms: float | None = None,
                        capture_source: str = "manual") -> int:
        if capture_source not in {"manual", "active_probe", "proxy_capture"}:
            raise ValueError("capture_source inválido")
        if isinstance(req_body, str):
            req_body = req_body.encode("utf-8", "replace")
        if isinstance(resp_body, str):
            resp_body = resp_body.encode("utf-8", "replace")
        host = urlsplit(url).hostname or ""
        req_sha = hashlib.sha256(req_body or b"").hexdigest()
        resp_sha = hashlib.sha256(resp_body or b"").hexdigest()
        cur = self.con.execute(
            "INSERT INTO bx_trocas(metodo,url,host,req_headers,req_body,status,"
            "resp_headers,resp_body,latencia_ms,req_sha256,resp_sha256,criado_em,capture_source)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (metodo, url, host, json.dumps(req_headers), req_body, status,
             json.dumps(resp_headers), resp_body, latencia_ms,
             req_sha, resp_sha, time.time(), capture_source))
        self.con.commit()
        troca_id = cur.lastrowid
        # corpos grandes vao para blobs; no banco fica o hash
        for sha, corpo in ((req_sha, req_body), (resp_sha, resp_body)):
            # corpo vazio tambem e evidencia: o hash pode apontar para "nada"
            caminho = self.pasta / "blobs" / sha[:2] / f"{sha}.bin"
            if not caminho.exists():
                caminho.parent.mkdir(parents=True, exist_ok=True)
                caminho.write_bytes(corpo or b"")
        return troca_id

    # ------------------------------------------------------------- evidencia
    def anexar(self, achado_id: int, troca_id: int, nota: str = "",
               role: str = "supporting") -> int:
        """Liga tráfego íntegro ao achado e promove somente prova reproduzida."""
        if role not in {"baseline", "proof", "verification", "supporting"}:
            raise ValueError("role deve ser baseline|proof|verification|supporting")
        achado = self.con.execute(
            "SELECT poc FROM bx_achados WHERE id=?", (achado_id,)).fetchone()
        troca = self.con.execute(
            "SELECT * FROM bx_trocas WHERE id=?", (troca_id,)).fetchone()
        if achado is None or troca is None:
            raise ValueError("achado ou troca inexistente")
        if not self._troca_integra(troca):
            raise ValueError("hash da troca não confere com os blobs capturados")
        if role in {"proof", "verification"} and not self._host_em_escopo(troca["host"]):
            raise ValueError("tráfego de prova fora do escopo autorizado")
        if role in {"proof", "verification"}:
            from .scope import host_belongs_to_target
            engagement = self.con.execute(
                "SELECT e.alvo FROM bx_achados a "
                "JOIN bx_intents i ON i.id=a.intent_id "
                "JOIN bx_engajamentos e ON e.goal_id=i.goal_id "
                "WHERE a.id=?", (achado_id,)).fetchone()
            if engagement is None or not host_belongs_to_target(
                    troca["host"], engagement["alvo"]):
                raise ValueError("tráfego de prova não pertence ao alvo do engajamento")
        if role in {"proof", "verification"} and not 100 <= int(troca["status"] or 0) <= 599:
            raise ValueError("prova reproduzida exige resposta HTTP válida")
        if role in {"proof", "verification"} and troca["capture_source"] != "verified_proof":
            raise ValueError("prova exige resultado confirmado pelo verificador")
        if role in {"proof", "verification"} and not str(achado["poc"]).strip():
            raise ValueError("prova reproduzida exige PoC registrado")
        cur = self.con.execute(
            "INSERT INTO bx_evidencias(achado_id, troca_id, role, nota, criado_em)"
            " VALUES(?,?,?,?,?)", (achado_id, troca_id, role, nota, time.time()))
        if role in {"proof", "verification"}:
            self.con.execute(
                "UPDATE bx_achados SET confianca='confirmado' WHERE id=?", (achado_id,))
        self.con.commit()
        return cur.lastrowid

    def marcar_provas_verificadas(self, troca_ids: list[int]) -> None:
        """Promove só capturas de payload após veredito reprodutível do verifier."""
        ids = sorted(set(int(troca_id) for troca_id in troca_ids))
        if not ids:
            raise ValueError("nenhuma troca de prova")
        placeholders = ",".join("?" for _ in ids)
        rows = self.con.execute(
            f"SELECT * FROM bx_trocas WHERE id IN ({placeholders})", ids).fetchall()
        if len(rows) != len(ids):
            raise ValueError("troca de prova inexistente")
        if any(
            row["capture_source"] != "active_probe"
            or not self._host_em_escopo(row["host"])
            or not 100 <= int(row["status"] or 0) <= 599
            or not self._troca_integra(row)
            for row in rows
        ):
            raise ValueError("troca não é captura íntegra de probe autorizado")
        self.con.execute(
            f"UPDATE bx_trocas SET capture_source='verified_proof' "
            f"WHERE id IN ({placeholders})", ids)
        self.con.commit()

    def _troca_integra(self, troca: sqlite3.Row) -> bool:
        for campo, sha_campo in (("req_body", "req_sha256"),
                                 ("resp_body", "resp_sha256")):
            corpo = bytes(troca[campo] or b"")
            sha = hashlib.sha256(corpo).hexdigest()
            if sha != troca[sha_campo]:
                return False
            blob = self.pasta / "blobs" / sha[:2] / f"{sha}.bin"
            if not blob.is_file() or hashlib.sha256(blob.read_bytes()).hexdigest() != sha:
                return False
        return True

    def marcar_reteste_verificado(self, troca_ids: list[int]) -> None:
        ids = sorted(set(int(value) for value in troca_ids))
        if len(ids) < 3:
            raise ValueError("reteste negativo exige rodada completa")
        marks = ",".join("?" for _ in ids)
        rows = self.con.execute(
            f"SELECT * FROM bx_trocas WHERE id IN ({marks})", ids).fetchall()
        if len(rows) != len(ids) or any(
            row["capture_source"] != "active_probe"
            or not self._host_em_escopo(row["host"])
            or not 100 <= int(row["status"] or 0) <= 599
            or not self._troca_integra(row) for row in rows
        ):
            raise ValueError("reteste exige rodada íntegra em escopo")
        self.con.execute(
            f"UPDATE bx_trocas SET capture_source='verified_retest' WHERE id IN ({marks})", ids)
        self.con.commit()

    def registrar_reteste(self, achado_id: int, verdict: str, verifier: str,
                          motivo: str, troca_ids: list[int]) -> int:
        if verdict not in {"reproduced", "fixed", "inconclusive"}:
            raise ValueError("verdict de reteste inválido")
        achado = self.con.execute(
            "SELECT confianca FROM bx_achados WHERE id=?", (achado_id,)).fetchone()
        if achado is None or achado["confianca"] != "confirmado":
            raise ValueError("reteste requer achado confirmado")
        ids = sorted(set(int(value) for value in troca_ids))
        if verdict == "fixed" and len(ids) < 3:
            raise ValueError("reteste negativo incompleto")
        if verdict == "reproduced" and not ids:
            raise ValueError("reprodução exige tráfego de prova")
        if verdict in {"reproduced", "fixed"}:
            expected_source = "verified_proof" if verdict == "reproduced" else "verified_retest"
            marks = ",".join("?" for _ in ids)
            rows = self.con.execute(
                f"SELECT * FROM bx_trocas WHERE id IN ({marks})", ids).fetchall()
            if len(rows) != len(ids) or any(
                row["capture_source"] != expected_source
                or not self._host_em_escopo(row["host"])
                or not 100 <= int(row["status"] or 0) <= 599
                or not self._troca_integra(row) for row in rows
            ):
                raise ValueError("reteste exige evidência validada para o veredito")
        cur = self.con.execute(
            "INSERT INTO bx_retestes(achado_id,verdict,verifier,motivo,criado_em) VALUES(?,?,?,?,?)",
            (achado_id, verdict, verifier, motivo, time.time()))
        for tid in ids:
            self.con.execute(
                "INSERT INTO bx_reteste_trocas(reteste_id,troca_id,role) VALUES(?,?,?)",
                (cur.lastrowid, tid, verdict))
        self.con.commit()
        if cur.lastrowid is None:
            raise sqlite3.DatabaseError("reteste inserido sem id")
        return cur.lastrowid

    def retestes(self, achado_id: int) -> list[dict]:
        rows = self.con.execute(
            "SELECT * FROM bx_retestes WHERE achado_id=? ORDER BY id", (achado_id,)).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["troca_ids"] = [r[0] for r in self.con.execute(
                "SELECT troca_id FROM bx_reteste_trocas WHERE reteste_id=? ORDER BY troca_id",
                (row["id"],))]
            result.append(item)
        return result

    def _host_em_escopo(self, host: str) -> bool:
        try:
            rows = self.con.execute(
                "SELECT regra, alvo FROM bx_escopo").fetchall()
        except sqlite3.OperationalError:
            return False
        if not rows:
            return False
        denied = {row["alvo"] for row in rows if row["regra"] == "deny"}
        if host in denied or any(host.endswith("." + item) for item in denied):
            return False
        allowed = {row["alvo"] for row in rows if row["regra"] == "allow"}
        return host in allowed or any(host.endswith("." + item) for item in allowed)

    def trocas_do_achado(self, achado_id: int) -> list[dict]:
        self.con.execute(
            "CREATE TABLE IF NOT EXISTS bx_evidencias ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "achado_id INTEGER NOT NULL, troca_id INTEGER NOT NULL,"
            "role TEXT NOT NULL DEFAULT 'supporting',"
            "nota TEXT NOT NULL DEFAULT '', criado_em REAL NOT NULL)")
        return [dict(r) for r in self.con.execute(
            "SELECT t.*, e.role, e.nota FROM bx_evidencias e JOIN bx_trocas t"
            " ON t.id = e.troca_id WHERE e.achado_id=? ORDER BY t.id",
            (achado_id,))]

    def exportar_verificacao(self, achado_id: int) -> dict:
        """Pacote que o verifier re-lê: achado + trocas brutas + hashes.
        Nao inclui a analise do worker (que pode estar errada)."""
        ach = self.con.execute(
            "SELECT * FROM bx_achados WHERE id=?", (achado_id,)).fetchone()
        if ach is None:
            return {}
        trocas = self.trocas_do_achado(achado_id)
        for t in trocas:
            for sha in ("req_sha256", "resp_sha256"):
                blob = self.pasta / "blobs" / t[sha][:2] / f"{t[sha]}.bin"
                t[sha + "_presente"] = (
                    blob.is_file()
                    and hashlib.sha256(blob.read_bytes()).hexdigest() == t[sha]
                )
        return {"achado": dict(ach), "trocas": trocas}

    def limpar_antigas(self, dias: int) -> int:
        """Retencao de trafego (padrao do ARTEX): trocas fora da janela saem,
        evidencias atadas a achados ficam."""
        limite = time.time() - dias * 86400
        cur = self.con.execute(
            "DELETE FROM bx_trocas WHERE criado_em < ? AND id NOT IN"
            " (SELECT troca_id FROM bx_evidencias)", (limite,))
        self.con.commit()
        return cur.rowcount
