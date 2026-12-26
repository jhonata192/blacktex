"""Ferramentas de evidencia/probe/cadeias/egress do Blackex.

Camada 2 do modelo ARTEX: o agente captura trafego (evidencia), decide
injecao em codigo (probes) e le as cadeias computadas do grafo.
O gate RoE continua antes de tudo (tools/calls.py).
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from blackex_artex import probes as P
from blackex_artex.egresso import Governador
from blackex_artex.evidencias import LojaEvidencias
from blackex_artex.gate import RECUSA, escopo_permite
from blackex_artex.scope import host_belongs_to_target, host_from_target
from blackex_constants import get_blackex_home
from tools.registry import registry



def _db() -> str:
    base = Path(get_blackex_home())
    base.mkdir(parents=True, exist_ok=True)
    return str(base / "blackex_grafos.db")


def _ok(**kw) -> str:
    return json.dumps({"success": True, **kw}, ensure_ascii=False)


def _err(msg: str) -> str:
    return json.dumps({"success": False, "error": msg}, ensure_ascii=False)


# ------------------------------------------------------------- evidencia
def blackex_record_exchange(args: dict) -> str:
    return _blackex_record_exchange(args.get("metodo"), args.get("url"), args.get("status"), args.get("req_body", ""), args.get("resp_body", ""), args.get("req_headers", ""), args.get("resp_headers", ""), args.get("latencia_ms"))


def _blackex_record_exchange(metodo: str, url: str, status: int,
                            req_body: str = "", resp_body: str = "",
                            req_headers: str = "{}", resp_headers: str = "{}",
                            latencia_ms: float = 0) -> str:
    if not url.strip():
        return _err("url vazia")
    try:
        loja = LojaEvidencias(_db(), Path(_db()).parent / "evidencias")
        tid = loja.registrar_troca(metodo, url,
                                   json.loads(req_headers or "{}"), req_body,
                                   int(status),
                                   json.loads(resp_headers or "{}"), resp_body,
                                   float(latencia_ms or 0))
        return _ok(troca_id=tid)
    except (OSError, sqlite3.Error, TypeError, ValueError, RuntimeError) as e:
        return _err(f"{type(e).__name__}: {e}")


def blackex_attach_evidence(args: dict) -> str:
    achado_id = args.get("achado_id")
    if not isinstance(achado_id, int):
        return _err("achado_id deve ser inteiro")
    if "troca_ids" in args:
        troca_ids = args.get("troca_ids")
        if not isinstance(troca_ids, list) or not all(
                isinstance(item, int) for item in troca_ids):
            return _err("troca_ids deve ser uma lista de inteiros")
        return _blackex_attach_evidence_many(
            achado_id, troca_ids, args.get("nota", ""),
            args.get("role", "supporting"))
    troca_id = args.get("troca_id")
    if not isinstance(troca_id, int):
        return _err("troca_id deve ser inteiro")
    return _blackex_attach_evidence(achado_id, troca_id,
                                    args.get("nota", ""), args.get("role", "supporting"))


def _blackex_attach_evidence(achado_id: int, troca_id: int, nota: str = "",
                             role: str = "supporting") -> str:
    try:
        loja = LojaEvidencias(_db(), Path(_db()).parent / "evidencias")
        eid = loja.anexar(int(achado_id), int(troca_id), nota, role)
        return _ok(evidencia_id=eid, role=role,
                   confirmado=role in {"proof", "verification"})
    except (OSError, sqlite3.Error, TypeError, ValueError, RuntimeError) as e:
        return _err(f"{type(e).__name__}: {e}")


def _blackex_attach_evidence_many(achado_id: int, troca_ids: list[int],
                                  nota: str = "", role: str = "supporting") -> str:
    if not isinstance(troca_ids, list) or not troca_ids:
        return _err("troca_ids deve ser uma lista não vazia")
    if len(troca_ids) > 100:
        return _err("máximo de 100 trocas por chamada")
    attached = []
    failed = []
    try:
        loja = LojaEvidencias(_db(), Path(_db()).parent / "evidencias")
        try:
            for traffic_id in dict.fromkeys(troca_ids):
                try:
                    evidence_id = loja.anexar(int(achado_id), int(traffic_id), nota, role)
                    attached.append({"troca_id": int(traffic_id), "evidencia_id": evidence_id})
                except (OSError, sqlite3.Error, TypeError, ValueError, RuntimeError) as e:
                    failed.append({"troca_id": traffic_id,
                                   "error": f"{type(e).__name__}: {e}"})
        finally:
            loja.con.close()
        return json.dumps({"success": not failed, "attached": attached, "failed": failed},
                          ensure_ascii=False)
    except (OSError, sqlite3.Error, TypeError, ValueError, RuntimeError) as e:
        return _err(f"{type(e).__name__}: {e}")


def blackex_export_verification(args: dict) -> str:
    return _blackex_export_verification(args.get("achado_id"))


def _blackex_export_verification(achado_id: int) -> str:
    try:
        loja = LojaEvidencias(_db(), Path(_db()).parent / "evidencias")
        return _ok(pacote=loja.exportar_verificacao(int(achado_id)))
    except (OSError, sqlite3.Error, TypeError, ValueError, RuntimeError) as e:
        return _err(f"{type(e).__name__}: {e}")


# ----------------------------------------------------------------- probes
def _engagement_target_error(url: str) -> str:
    """Require an active engagement whose target covers the HTTP probe host."""
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
    except ValueError:
        return "probe exige uma URL HTTP(S) válida"
    if parsed.scheme not in {"http", "https"} or not host:
        return "probe exige uma URL HTTP(S) válida"
    try:
        con = sqlite3.connect(_db())
        try:
            targets = con.execute(
                "SELECT alvo FROM bx_engajamentos WHERE estado='running'"
            ).fetchall()
        finally:
            con.close()
    except sqlite3.Error:
        return "probe exige um engajamento ativo para o alvo"
    if not any(host_belongs_to_target(host, target[0]) for target in targets):
        return "host do probe não corresponde a nenhum engajamento ativo"
    return ""


def _sender_http():
    """Sender de probe: request HTTP via urllib (sem deps novas), rota
    mediada pelo governador de egresso (token bucket + backoff)."""
    gov = Governador()
    from urllib import request as _ur
    from urllib.error import HTTPError

    class NoRedirect(_ur.HTTPRedirectHandler):
        def redirect_request(self, *_args, **_kwargs):
            return None

    opener = _ur.build_opener(NoRedirect)

    def sender(valor: str, lugar: str):
        # o probe troca o VALOR do parametro na url; a chamada aqui e crua:
        # o agente passou a url ja com {valor} no lugar certo
        url = valor
        host = host_from_target(url)
        if not host or not escopo_permite(host):
            return type("R", (), {"status": 0, "corpo": "", "headers": {},
                                  "erro": f"{RECUSA} alvo em deny no escopo: {host}"})()

        def enviar(url_requisicao: str):
            try:
                with opener.open(url_requisicao, timeout=15) as r:
                    corpo = r.read(200_000).decode("utf-8", "replace")
                    return type("R", (), {"status": r.status, "corpo": corpo,
                                          "headers": dict(r.headers), "erro": ""})()
            except HTTPError as e:
                corpo = (e.read(200_000) or b"").decode("utf-8", "replace")
                return type("R", (), {"status": e.code, "corpo": corpo,
                                      "headers": dict(e.headers), "erro": ""})()

        started = time.monotonic()
        try:
            response = gov.chamar(url, enviar)
            elapsed_ms = (time.monotonic() - started) * 1000
            loja = LojaEvidencias(_db(), Path(_db()).parent / "evidencias")
            try:
                response.troca_id = loja.registrar_troca(
                    "GET", url, {}, "", response.status, response.headers,
                    response.corpo, elapsed_ms, capture_source="active_probe")
            finally:
                loja.con.close()
            return response
        except Exception as e:
            return type("R", (), {"status": 0, "corpo": "", "headers": {},
                                  "erro": str(e)})()
    return sender


def _url_com_parametro(url_modelo: str, param: str, valor: str) -> str:
    if not isinstance(param, str) or not param:
        raise ValueError("param deve ser um nome não vazio")
    partes = urlsplit(url_modelo)
    pares = parse_qsl(partes.query, keep_blank_values=True)
    ocorrencias = sum(nome == param for nome, _ in pares)
    if ocorrencias > 1:
        raise ValueError(
            f"parâmetro {param!r} aparece mais de uma vez; verificação ambígua")
    if ocorrencias:
        pares = [(nome, valor if nome == param else atual)
                 for nome, atual in pares]
    else:
        pares.append((param, valor))
    return urlunsplit((partes.scheme, partes.netloc, partes.path,
                       urlencode(pares), partes.fragment))


def blackex_verify_sqli(args: dict) -> str:
    return _blackex_verify_sqli(args.get("url_modelo"), args.get("param"), args.get("valor_atual"))


def _blackex_verify_sqli(url_modelo: str, param: str, valor_atual: str) -> str:
    if not url_modelo.strip():
        return _err("url vazia")
    target_error = _engagement_target_error(url_modelo)
    if target_error:
        return _err(target_error)
    try:
        def sender(valor: str, lugar: str) -> object:
            url = _url_com_parametro(url_modelo, param, valor)
            response = http_sender(url, lugar)
            if getattr(response, "troca_id", None):
                captures.append((valor, response.troca_id))
            return response

        http_sender = _sender_http()
        captures = []
        r = P.verify_sqli(sender, valor_atual, max_requests=16)
        baseline_ids = [traffic_id for value, traffic_id in captures if value == valor_atual]
        proof_ids = r.evidencia_ids
        if r.verdicto == "confirmed":
            loja = LojaEvidencias(_db(), Path(_db()).parent / "evidencias")
            try:
                loja.marcar_provas_verificadas(proof_ids)
            finally:
                loja.con.close()
        return _ok(verdicto=r.verdicto, tecnica=r.tecnica, motivo=r.motivo,
                   requests=r.requests_enviados, baseline_traffic_ids=baseline_ids,
                   proof_traffic_ids=proof_ids, verification_traffic_ids=r.verification_ids)
    except (OSError, sqlite3.Error, TypeError, ValueError, KeyError, RuntimeError) as e:
        return _err(f"{type(e).__name__}: {e}")


def blackex_verify_timing(args: dict) -> str:
    return _blackex_verify_timing(args.get("url_modelo"), args.get("param"), args.get("valor_atual"), args.get("delay_s"))


def _blackex_verify_timing(url_modelo: str, param: str, valor_atual: str,
                          delay_s: float = 2.0) -> str:
    if not url_modelo.strip():
        return _err("url vazia")
    target_error = _engagement_target_error(url_modelo)
    if target_error:
        return _err(target_error)
    try:
        def sender(valor: str, lugar: str) -> object:
            url = _url_com_parametro(url_modelo, param, valor)
            response = http_sender(url, lugar)
            if getattr(response, "troca_id", None):
                captures.append((valor, response.troca_id))
            return response

        http_sender = _sender_http()
        captures = []
        r = P.verify_timing(sender, valor_atual, delay_s=delay_s, max_requests=18)
        baseline_ids = [traffic_id for value, traffic_id in captures if value == valor_atual]
        proof_ids = r.evidencia_ids
        if r.verdicto == "confirmed":
            loja = LojaEvidencias(_db(), Path(_db()).parent / "evidencias")
            try:
                loja.marcar_provas_verificadas(proof_ids)
            finally:
                loja.con.close()
        return _ok(verdicto=r.verdicto, tecnica=r.tecnica, motivo=r.motivo,
                   requests=r.requests_enviados, baseline_traffic_ids=baseline_ids,
                   proof_traffic_ids=proof_ids, verification_traffic_ids=r.verification_ids)
    except (OSError, sqlite3.Error, TypeError, ValueError, KeyError, RuntimeError) as e:
        return _err(f"{type(e).__name__}: {e}")


def blackex_retest_finding(args: dict) -> str:
    achado_id = args.get("achado_id")
    verifier, url_modelo = args.get("verifier"), args.get("url_modelo")
    param, valor_atual = args.get("param"), args.get("valor_atual")
    delay_s = args.get("delay_s", 2.0)
    if not isinstance(achado_id, int):
        return _err("achado_id deve ser inteiro")
    if not (isinstance(verifier, str) and isinstance(url_modelo, str)
            and isinstance(param, str) and isinstance(valor_atual, str)):
        return _err("verifier, url_modelo, param e valor_atual devem ser texto")
    if not isinstance(delay_s, (int, float)):
        return _err("delay_s deve ser numérico")
    return _blackex_retest_finding(achado_id, verifier, url_modelo, param,
                                   valor_atual, float(delay_s))


def _blackex_retest_finding(achado_id: int, verifier: str, url_modelo: str,
                            param: str, valor_atual: str, delay_s: float = 2.0) -> str:
    if verifier not in {"sqli", "timing"}:
        return _err("verifier deve ser sqli ou timing")
    try:
        loja = LojaEvidencias(_db(), Path(_db()).parent / "evidencias")
        original = loja.con.execute(
            "SELECT t.* FROM bx_evidencias e JOIN bx_trocas t ON t.id=e.troca_id "
            "WHERE e.achado_id=? AND e.role IN ('proof','verification') ORDER BY t.id LIMIT 1",
            (int(achado_id),)).fetchone()
        if original is None:
            return _err("achado não tem endpoint de prova registrado")
        if not loja._host_em_escopo(original["host"]):
            loja.con.close()
            return _err("host da prova não está no escopo autorizado atual")
        old, new = urlsplit(original["url"]), urlsplit(url_modelo)
        old_pairs = parse_qsl(old.query, keep_blank_values=True)
        new_pairs = parse_qsl(new.query, keep_blank_values=True)
        old_count = sum(name == param for name, _ in old_pairs)
        new_count = sum(name == param for name, _ in new_pairs)
        old_other = [(name, value) for name, value in old_pairs if name != param]
        new_other = [(name, value) for name, value in new_pairs if name != param]
        if ((old.scheme, old.netloc, old.path) !=
                (new.scheme, new.netloc, new.path)
                or old_count != 1 or new_count != 1
                or old_other != new_other):
            return _err("retaste deve usar o mesmo endpoint e conjunto de parâmetros da prova")
        loja.con.close()
        result = json.loads(
            _blackex_verify_sqli(url_modelo, param, valor_atual) if verifier == "sqli"
            else _blackex_verify_timing(url_modelo, param, valor_atual, delay_s))
        if not result.get("success"):
            return _err(result.get("error", "verificador falhou"))
        ids = result.get("proof_traffic_ids", []) if result["verdicto"] == "confirmed" else result.get("verification_traffic_ids", [])
        verdict = {"confirmed": "reproduced", "not_detected": "fixed"}.get(
            result["verdicto"], "inconclusive")
        store = LojaEvidencias(_db(), Path(_db()).parent / "evidencias")
        if verdict == "fixed":
            store.marcar_reteste_verificado(ids)
        reteste_id = store.registrar_reteste(
            int(achado_id), verdict, verifier, result.get("motivo", ""), ids)
        store.con.close()
        return _ok(reteste_id=reteste_id, verdict=verdict,
                   traffic_ids=ids, motivo=result.get("motivo", ""))
    except (OSError, sqlite3.Error, TypeError, ValueError, RuntimeError) as e:
        return _err(f"{type(e).__name__}: {e}")


def blackex_batch_probe(args: dict) -> str:
    return _blackex_batch_probe(args.get("url_modelo"), args.get("param"), args.get("valor_atual"), args.get("valores"))


def _blackex_batch_probe(url_modelo: str, param: str, valor_atual: str,
                        valores: str) -> str:
    if not url_modelo.strip():
        return _err("url vazia")
    if not valores.strip():
        return _err("valores vazios (lista separada por virgula)")
    try:
        captures = []

        def sender(valor: str, lugar: str) -> object:
            url = _url_com_parametro(url_modelo, param, valor)
            response = http_sender(url, lugar)
            if getattr(response, "troca_id", None):
                captures.append((valor, response.troca_id))
            return response

        http_sender = _sender_http()
        r = P.batch_probe(sender, valor_atual, [v.strip() for v in valores.split(",")],
                          max_requests=25)
        return _ok(verdicto=r.verdicto, tecnica=r.tecnica, motivo=r.motivo,
                   requests=r.requests_enviados,
                   traffic_ids=[traffic_id for _, traffic_id in captures])
    except (OSError, sqlite3.Error, TypeError, ValueError, KeyError, RuntimeError) as e:
        return _err(f"{type(e).__name__}: {e}")


# ---------------------------------------------------------------- cadeias
def blackex_unlocked_chains(args: dict) -> str:
    return _blackex_unlocked_chains()


def _blackex_unlocked_chains() -> str:
    try:
        from blackex_artex.cadeias import computar_cadeias
        con = sqlite3.connect(_db())
        con.row_factory = sqlite3.Row
        entradas = computar_cadeias(con)
        con.close()
        return _ok(cadeias=[
            {"chain_id": e.chain_id, "achado_id": e.achado_id,
             "classe": e.classe, "next": e.next, "nivel": e.nivel,
             "prioridade": e.prioridade} for e in entradas])
    except Exception as e:
        return _err(f"{type(e).__name__}: {e}")


def blackex_chain_done(args: dict) -> str:
    return _blackex_chain_done(args.get("chain_id"))


def _blackex_chain_done(chain_id: int) -> str:
    try:
        from blackex_artex.cadeias import marcar_feito
        con = sqlite3.connect(_db())
        marcar_feito(con, int(chain_id))
        con.close()
        return _ok(chain_id=chain_id)
    except Exception as e:
        return _err(f"{type(e).__name__}: {e}")


# ----------------------------------------------------------------- report
def blackex_report(args: dict) -> str:
    return _blackex_report(args.get("formato"))


def _blackex_report(formato: str = "markdown") -> str:
    if formato not in ("markdown", "json", "csv", "sarif"):
        return _err("formato: markdown|json|csv|sarif")
    try:
        from blackex_artex.side_question import Report
        con = sqlite3.connect(_db())
        con.row_factory = sqlite3.Row
        rep = Report(con)
        corpo = (rep.markdown() if formato == "markdown"
                 else rep.json_report() if formato == "json"
                 else rep.csv_report() if formato == "csv"
                 else rep.sarif_report())
        con.close()
        return _ok(formato=formato, corpo=corpo)
    except Exception as e:
        return _err(f"{type(e).__name__}: {e}")


# ---------------------------------------------------------- side question
def blackex_ask_operator(args: dict) -> str:
    return _blackex_ask_operator(args.get("pergunta"), args.get("timeout_s"))


def _blackex_ask_operator(pergunta: str, timeout_s: float = 300.0) -> str:
    if not pergunta.strip():
        return _err("pergunta vazia")
    # TURBO MODE (o padrao do ARTEX, "Control without slowing down"): quando
    # ligado, a aprovacao e aceita automaticamente (decided_by: turbo) — o
    # deny continua bloqueando, e cada decisao fica registrada no grafo
    try:
        from blackex_artex.grafo import GrafoBlackex
        g = GrafoBlackex(_db())
        r_t = g.con.execute(
            "SELECT 1 FROM bx_escopo WHERE regra='turbo' LIMIT 1").fetchone()
        if r_t:
            g.record_fact(0, f"[turbo] aprovado automaticamente: {pergunta[:80]}",
                          source="turbo")
            return _ok(resposta="aprovado (turbo)", decided_by="turbo",
                       nota="o turbo aceita automaticamente; o deny continua bloqueando")
    except Exception:
        pass
    try:
        from blackex_artex.side_question import SideQuestion
        sq = SideQuestion(_db())
        r = sq.perguntar(pergunta.strip(), timeout_s=float(timeout_s))
        return _ok(resposta=r) if r is not None else _ok(resposta=None,
                                                         nota="timeout: o intent fica suspenso")
    except Exception as e:
        return _err(f"{type(e).__name__}: {e}")


def blackex_answer_operator(args: dict) -> str:
    return _blackex_answer_operator(args.get("id"), args.get("resposta"))


def _blackex_answer_operator(id: int, resposta: str) -> str:
    if not resposta.strip():
        return _err("resposta vazia")
    try:
        from blackex_artex.side_question import SideQuestion
        sq = SideQuestion(_db())
        ok = sq.responder(int(id), resposta.strip())
        return _ok(respondido=ok)
    except Exception as e:
        return _err(f"{type(e).__name__}: {e}")


# -------------------------------------------------------------- registry
SCHEMA = {
    "blackex_record_exchange": {
        "description": "Captura uma troca HTTP como evidencia (hash SHA-256 dos corpos em blobs). Toda analise aponta para trocas, nao para opiniao.",
        "parameters": {"type": "object", "properties": {
            "metodo": {"type": "string"}, "url": {"type": "string"},
            "status": {"type": "integer"}, "req_body": {"type": "string"},
            "resp_body": {"type": "string"},
            "req_headers": {"type": "string"}, "resp_headers": {"type": "string"},
            "latencia_ms": {"type": "number"}},
            "required": ["metodo", "url", "status"]}},
    "blackex_attach_evidence": {
        "description": "Liga uma ou várias trocas capturadas ao achado. Lotes retornam attached e failed por ID. proof/verification só confirma com IDs promovidos por um veredito confirmed do verifier, PoC, host autorizado e hashes íntegros; baseline/supporting não provam.",
        "parameters": {"type": "object", "properties": {
            "achado_id": {"type": "integer"}, "troca_id": {"type": "integer"},
            "troca_ids": {"type": "array", "items": {"type": "integer"}, "minItems": 1},
            "role": {"type": "string", "enum": ["baseline", "proof", "verification", "supporting"]},
            "nota": {"type": "string"}},
            "required": ["achado_id"],
            "anyOf": [{"required": ["troca_id"]}, {"required": ["troca_ids"]}]}},
    "blackex_export_verification": {
        "description": "Pacote do verifier: achado + trocas brutas + hashes, sem a analise do worker.",
        "parameters": {"type": "object", "properties": {"achado_id": {"type": "integer"}},
                       "required": ["achado_id"]}},
    "blackex_verify_sqli": {
        "description": "Veredito de SQLi por baseline, reparo e reprodução em duas passadas. Captura requests/responses reais e retorna baseline_traffic_ids e proof_traffic_ids; só o veredito confirmed sustenta um achado.",
        "parameters": {"type": "object", "properties": {
            "url_modelo": {"type": "string", "description": "URL com query; o parametro e trocado"},
            "param": {"type": "string"}, "valor_atual": {"type": "string"}},
            "required": ["url_modelo", "param", "valor_atual"]}},
    "blackex_verify_timing": {
        "description": "Veredito de blind SQLi por tempo contra baseline, com reprodução e tráfego capturado. Retorna baseline_traffic_ids e proof_traffic_ids; só o veredito confirmed sustenta um achado.",
        "parameters": {"type": "object", "properties": {
            "url_modelo": {"type": "string"}, "param": {"type": "string"},
            "valor_atual": {"type": "string"}, "delay_s": {"type": "number"}},
            "required": ["url_modelo", "param", "valor_atual"]}},
    "blackex_retest_finding": {
        "description": "Retesta achado confirmado no mesmo endpoint, registra histórico append-only e retorna reproduced, fixed apenas com rodada negativa completa e íntegra, ou inconclusive. Capturas anteriores são preservadas.",
        "parameters": {"type": "object", "properties": {
            "achado_id": {"type": "integer"}, "verifier": {"type": "string", "enum": ["sqli", "timing"]},
            "url_modelo": {"type": "string"}, "param": {"type": "string"},
            "valor_atual": {"type": "string"}, "delay_s": {"type": "number"}},
            "required": ["achado_id", "verifier", "url_modelo", "param", "valor_atual"]}},
    "blackex_batch_probe": {
        "description": "N valores, 1 request cada, comparacao sem eco; pagina que muda sozinha e reportada como incomparavel.",
        "parameters": {"type": "object", "properties": {
            "url_modelo": {"type": "string"}, "param": {"type": "string"},
            "valor_atual": {"type": "string"},
            "valores": {"type": "string", "description": "lista separada por virgula"}},
            "required": ["url_modelo", "param", "valor_atual", "valores"]}},
    "blackex_unlocked_chains": {
        "description": "Cadeias de proximo passo computadas por regras fixas a partir de achados CONFIRMADOS (o planner le e despacha; nunca inventa).",
        "parameters": {"type": "object", "properties": {}, "required": []}},
    "blackex_chain_done": {
        "description": "Marca uma cadeia como feita (o intent que a executou).",
        "parameters": {"type": "object", "properties": {"chain_id": {"type": "integer"}},
                       "required": ["chain_id"]}},
    "blackex_report": {
        "description": "Entregavel dos achados: markdown|json|csv|sarif (SARIF 2.1.0). Zero achados e resultado valido.",
        "parameters": {"type": "object", "properties": {"formato": {"type": "string", "enum": ["markdown", "json", "csv", "sarif"]}},
                       "required": []}},
    "blackex_ask_operator": {
        "description": "Pergunta ao operador no meio do run (side question); o chamador fica suspenso ate responder ou o timeout.",
        "parameters": {"type": "object", "properties": {
            "pergunta": {"type": "string"}, "timeout_s": {"type": "number"}},
            "required": ["pergunta"]}},
    "blackex_answer_operator": {
        "description": "Responde uma pergunta pendente do operador (usado pela UI/gateway).",
        "parameters": {"type": "object", "properties": {
            "id": {"type": "integer"}, "resposta": {"type": "string"}},
            "required": ["id", "resposta"]}},
}

_HANDLERS = {
    "blackex_record_exchange": blackex_record_exchange,
    "blackex_attach_evidence": blackex_attach_evidence,
    "blackex_export_verification": blackex_export_verification,
    "blackex_verify_sqli": blackex_verify_sqli,
    "blackex_verify_timing": blackex_verify_timing,
    "blackex_retest_finding": blackex_retest_finding,
    "blackex_batch_probe": blackex_batch_probe,
    "blackex_unlocked_chains": blackex_unlocked_chains,
    "blackex_chain_done": blackex_chain_done,
    "blackex_report": blackex_report,
    "blackex_ask_operator": blackex_ask_operator,
    "blackex_answer_operator": blackex_answer_operator,
}

for _nome, _esq in SCHEMA.items():
    registry.register(
        name=_nome, toolset="blackex",
        schema={"name": _nome, **_esq},
        handler=_HANDLERS[_nome])
