"""Probes do ARTEX no Blackex: veredito em codigo, nao em leitura.

Porta do agent/probe_tools.go + traffic/probe_compare.go:
- verify_sqli: envia a request original, com aspa desbalanceada e com
  valor balanceado (preservando o original), compara sem o eco do valor.
- verify_timing: delay SQL (SLEEP/BENCHMARK) x baseline; veredito por
  diferenca de tempo real, nao por texto.
- batch_probe: N valores, 1 request cada, dif ou igual.
Todos usam um `sender` injetado (request function); nada aqui toca a
rede por conta propria. A pagina NUNCA e lida pelo modelo para decidir.
"""
from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass, field
from typing import Callable

# remocao do eco: o valor enviado (e suas formas HTML/URL/JSON/backslash)
# sai da resposta antes da comparacao (padrao do probe_compare.go)
def _formas(valor: str) -> list[str]:
    f = {valor}
    f.add(valor.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
    try:
        from urllib.parse import quote
        f.add(quote(valor, safe=""))
    except Exception:
        pass
    try:
        import json
        f.add(json.dumps(valor)[1:-1])
        f.add(valor.replace("\\", "\\\\"))
    except Exception:
        pass
    return sorted(f, key=len, reverse=True)


def _sem_eco(resposta: str, valor: str) -> str:
    r = resposta
    for f in _formas(valor):
        r = r.replace(f, "")
    return r


def _normaliza(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


@dataclass
class Resposta:
    status: int
    corpo: str
    headers: dict = field(default_factory=dict)
    erro: str = ""
    troca_id: int | None = None


Sender = Callable[[str, str], Resposta]  # (valor_injetado, lugar) -> Resposta


# ------------------------------------------------------------------ sqli
@dataclass
class Familia:
    nome: str
    quebra: str
    repara: list[tuple[str, bool]]  # (valor, preservando)


def familias_sqli(valor: str) -> list[Familia]:
    fs = [Familia("single_quote", valor + "'", [
        (valor + "''", False), (valor + "'||'", True),
        (valor + "' '", True), (valor + "'+'", True)])]
    if re.fullmatch(r"-?\d+", valor or ""):
        fs.append(Familia("arithmetic", valor + "-", [(valor + "-0", True)]))
    fs.append(Familia("double_quote", valor + '"', [(valor + '""', False)]))
    return fs


ERROS_SQL = re.compile(
    r"(sql syntax|sqlite3?\.|mysql|postgresql|ora-\d{5}|unterminated|"
    r"syntax error|jdbc|odbc|t-sql|pdoexception|sqliteexception|"
    r"psql:|pg_query|mysql_query)", re.IGNORECASE)


@dataclass
class Veredito:
    verdicto: str            # confirmed|likely|filtered|not_detected|error
    tecnica: str = ""
    motivo: str = ""
    requests_enviados: int = 0
    evidencia_ids: list[int] = field(default_factory=list)
    verification_ids: list[int] = field(default_factory=list)


def verify_sqli(sender: Sender, valor: str, max_requests: int = 16) -> Veredito:
    """O padrao do ARTEX: aspa quebra + valor balanceado repara, DUAS vezes
    (reproducao), sem eco. Filtrado nunca e injecao."""
    enviados = 0
    verification_ids: list[int] = []
    if max_requests < 4:
        return Veredito("error", motivo="orcamento menor que o minimo do probe")

    def pegar(v: str) -> Resposta | None:
        nonlocal enviados
        if enviados >= max_requests:
            return None
        enviados += 1
        response = sender(v, "param")
        if response.troca_id is not None:
            verification_ids.append(response.troca_id)
        return response

    base_raw = pegar(valor)
    failure = _response_failure(base_raw, "request original falhou", "bloqueio no baseline",
                                enviados, verification_ids)
    if failure:
        return failure
    assert base_raw is not None
    base = _sem_eco(_normaliza(base_raw.corpo), valor)

    for fam in familias_sqli(valor):
        quebra = None
        r = pegar(fam.quebra)
        if r is not None and not r.erro:
            quebra = _sem_eco(_normaliza(r.corpo), valor)
        quebra_raw = r
        failure = _response_failure(quebra_raw, "request de payload falhou",
                                    "bloqueio no probe", enviados, verification_ids)
        if failure:
            return failure
        assert quebra_raw is not None
        tem_erro_db = bool(ERROS_SQL.search(quebra_raw.corpo))
        difere = quebra is not None and _normaliza(quebra) != base
        if not difere and not tem_erro_db:
            continue
        # valor balanceado que preserva o original deve restaurar a resposta
        reparos = [p for p, preserv in fam.repara if preserv]
        if not reparos:
            continue
        reparo = None
        rep_val = next(p for p, preserv in fam.repara if preserv)
        r2 = pegar(rep_val)
        if r2 is not None and not r2.erro:
            reparo = _sem_eco(_normaliza(r2.corpo), valor)
        reparo_raw = r2
        failure = _response_failure(reparo_raw, "request de reparo falhou",
                                    "bloqueio no reparo", enviados, verification_ids)
        if failure:
            return failure
        assert reparo_raw is not None
        igual_ao_original = reparo is not None and _normaliza(reparo) == base
        tec = (f"{fam.nome}: quebra '{fam.quebra[-12:]}' -> "
               f"repara '{rep_val[-12:]}'.")
        # SEGUNDA passada (reproducao) — o padrao do ARTEX
        quebra2_raw = pegar(fam.quebra)
        if quebra2_raw is None:
            return Veredito("error", motivo="sem segunda passada",
                            requests_enviados=enviados,
                            verification_ids=verification_ids)
        if quebra2_raw.erro:
            return Veredito("error", motivo="segunda passada falhou",
                            requests_enviados=enviados,
                            verification_ids=verification_ids)
        if quebra2_raw.status in (403, 429):
            return Veredito("filtered", motivo="bloqueio na segunda passada",
                            requests_enviados=enviados,
                            verification_ids=verification_ids)
        quebra2 = _sem_eco(_normaliza(quebra2_raw.corpo), valor)
        difere2 = _normaliza(quebra2) != base
        if tem_erro_db and difere and difere2:
            return Veredito("confirmed", tecnica=tec,
                            motivo="erro de DB nas duas passadas e quebra difere do baseline",
                            requests_enviados=enviados,
                            evidencia_ids=_ids_troca(quebra_raw, quebra2_raw),
                            verification_ids=verification_ids)
        if difere and difere2 and igual_ao_original:
            return Veredito("likely", tecnica=tec,
                            motivo=("quebra/reparo repetido sem erro SQL específico; "
                                    "precisa de prova semântica"),
                            requests_enviados=enviados,
                            verification_ids=verification_ids)
        if difere or difere2:
            return Veredito("likely", tecnica=tec,
                            motivo="diferenca sem reproducao limpa em duas passadas",
                            requests_enviados=enviados,
                            verification_ids=verification_ids)
    return Veredito("not_detected", motivo="nenhuma familia diferiu",
                    requests_enviados=enviados,
                    verification_ids=verification_ids)


def _response_failure(response: Resposta | None, error_reason: str,
                      blocked_reason: str, sent: int,
                      evidence_ids: list[int]) -> Veredito | None:
    if response is None:
        return Veredito("error", motivo="orcamento acabou", requests_enviados=sent,
                        verification_ids=evidence_ids)
    if response.erro:
        return Veredito("error", motivo=error_reason, requests_enviados=sent,
                        verification_ids=evidence_ids)
    if response.status in (403, 429):
        return Veredito("filtered", motivo=blocked_reason, requests_enviados=sent,
                        verification_ids=evidence_ids)
    return None


def _ids_troca(*respostas: Resposta | None) -> list[int]:
    return [resposta.troca_id for resposta in respostas
            if resposta is not None and resposta.troca_id is not None]


# ------------------------------------------------------------------ timing
def verify_timing(sender: Sender, valor: str, delay_s: float = 2.0,
                  max_requests: int = 18) -> Veredito:
    """Delay real (SLEEP(5)/BENCHMARK/pg_sleep) x baseline, com medicao
    em codigo. Confirmado exige atraso reproduzido e respostas HTTP válidas."""
    try:
        delay_s = float(delay_s)
    except (TypeError, ValueError):
        return Veredito("error", motivo="delay deve ser número entre 1 e 10 segundos")
    if not math.isfinite(delay_s) or not 1 <= delay_s <= 10:
        return Veredito("error", motivo="delay deve ficar entre 1 e 10 segundos")
    enviados = 0
    verification_ids: list[int] = []

    def pegar(v: str) -> tuple[Resposta | None, float]:
        nonlocal enviados
        if enviados >= max_requests:
            return None, 0.0
        enviados += 1
        t0 = time.monotonic()
        r = sender(v, "param")
        if r.troca_id is not None:
            verification_ids.append(r.troca_id)
        return r, (time.monotonic() - t0) * 1000

    base_ts = []
    for _ in range(2):
        r, dt = pegar(valor)
        if r is None:
            return Veredito("error", motivo="orcamento", requests_enviados=enviados,
                            verification_ids=verification_ids)
        if r.erro:
            return Veredito("error", motivo="baseline falhou", requests_enviados=enviados,
                            verification_ids=verification_ids)
        if r.status in (403, 429):
            return Veredito("filtered", motivo="bloqueio", requests_enviados=enviados,
                            verification_ids=verification_ids)
        if not 200 <= r.status < 300:
            return Veredito("error", motivo="baseline sem resposta HTTP 2xx testável",
                            requests_enviados=enviados,
                            verification_ids=verification_ids)
        base_ts.append(dt)

    payloads = [
        (valor + f"' AND SLEEP({delay_s:g})--", "mysql_sleep"),
        (valor + f"'; WAITFOR DELAY '0:0:{delay_s:g}'--", "mssql_waitfor"),
        (valor + f"'; SELECT pg_sleep({delay_s:g})--", "pg_sleep"),
    ]
    for payload, tec in payloads:
        r, dt = pegar(payload)
        if r is None:
            return Veredito("error", motivo="orcamento", requests_enviados=enviados,
                            verification_ids=verification_ids)
        if r.erro:
            return Veredito("error", motivo="payload falhou", requests_enviados=enviados,
                            verification_ids=verification_ids)
        if r.status in (403, 429):
            return Veredito("filtered", motivo="bloqueio no payload",
                            requests_enviados=enviados,
                            verification_ids=verification_ids)
        if not 200 <= r.status < 300:
            return Veredito("error", motivo="payload sem resposta HTTP 2xx testável",
                            requests_enviados=enviados,
                            verification_ids=verification_ids)
        media_base = sum(base_ts) / len(base_ts)
        if dt > media_base + (delay_s * 1000 * 0.8):
            # reproducao
            r2, dt2 = pegar(payload)
            if r2 is None:
                return Veredito("error", motivo="orcamento na reproducao",
                                requests_enviados=enviados,
                                verification_ids=verification_ids)
            if r2.erro:
                return Veredito("error", motivo="reproducao falhou",
                                requests_enviados=enviados,
                                verification_ids=verification_ids)
            if r2.status in (403, 429):
                return Veredito("filtered", motivo="bloqueio na reproducao",
                                requests_enviados=enviados,
                                verification_ids=verification_ids)
            if not 200 <= r2.status < 300:
                return Veredito("error", motivo="reproducao sem resposta HTTP 2xx testável",
                                requests_enviados=enviados,
                                verification_ids=verification_ids)
            if dt2 > media_base + (delay_s * 1000 * 0.8):
                return Veredito("confirmed", tecnica=tec,
                                motivo=f"{dt:.0f}/{dt2:.0f}ms vs baseline {media_base:.0f}ms",
                                requests_enviados=enviados,
                                evidencia_ids=_ids_troca(r, r2),
                                verification_ids=verification_ids)
    return Veredito("not_detected", motivo="sem delay reproduzido",
                    requests_enviados=enviados,
                    verification_ids=verification_ids)


# ------------------------------------------------------------ batch_probe
def batch_probe(sender: Sender, valor: str, valores: list[str],
                max_requests: int = 25) -> Veredito:
    """Qual valor muda a resposta e como; o padrao do ARTEX: cada valor
    uma request, comparacao sem eco, 2 requests do baseline."""
    enviados = 0

    def pegar(v: str) -> Resposta | None:
        nonlocal enviados
        if enviados >= max_requests:
            return None
        enviados += 1
        return sender(v, "param")

    b1 = pegar(valor)
    b2 = pegar(valor)
    if b1 is None or b2 is None:
        return Veredito("error", motivo="orcamento", requests_enviados=enviados)
    if b1.status in (403, 429):
        return Veredito("filtered", motivo="bloqueio", requests_enviados=enviados)
    b1n = _sem_eco(_normaliza(b1.corpo), valor)
    b2n = _sem_eco(_normaliza(b2.corpo), valor)
    if b1n != b2n:
        return Veredito("not_detected",
                        motivo="a pagina muda sozinha: nada e comparavel",
                        requests_enviados=enviados)
    mudancas = []
    for v in valores:
        r = pegar(v)
        if r is None:
            break
        rn = _sem_eco(_normaliza(r.corpo), valor)
        if rn != b1n or r.status != b1.status:
            mudancas.append({"valor": v, "status": r.status,
                             "mudou_corpo": rn != b1n})
    return Veredito("confirmed" if mudancas else "not_detected",
                    motivo=f"{len(mudancas)} valores mudaram a resposta",
                    requests_enviados=enviados,
                    tecnica="; ".join(m["valor"] for m in mudancas[:5]))
