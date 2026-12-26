import sys, os, tempfile

from blackex_decepticon.orquestrador import Orquestrador, OPPLAN, ESPECIALISTAS


def test_orquestrador_sem_roe_bloca_tudo():
    o = Orquestrador(roe=set())
    r = o.task("recon", "alvo.com", "mapear", lambda a, o_: {"estado": "OBSERVATIONS"})
    assert r["estado"] == "BLOCKED" and "RoE" in r["motivo"]


def test_orquestrador_fora_do_escopo_bloca():
    o = Orquestrador(roe={"exemplo.com"})
    r = o.task("recon", "evil.com", "mapear", lambda a, o_: {"estado": "OBSERVATIONS"})
    assert r["estado"] == "BLOCKED"
    # subdominio do RoE passa
    r2 = o.task("recon", "api.exemplo.com", "mapear", lambda a, o_: {"estado": "OBSERVATIONS"})
    assert r2["estado"] == "OBSERVATIONS"


def test_especialista_desconhecido_bloca():
    o = Orquestrador(roe={"exemplo.com"})
    r = o.task("hacker_maluco", "exemplo.com", "x", lambda a, o_: {})
    assert r["estado"] == "BLOCKED" and "desconhecido" in r["motivo"]


def test_excecao_do_especialista_vira_blocked():
    o = Orquestrador(roe={"exemplo.com"})
    def explodir(a, o_): raise RuntimeError("boom")
    r = o.task("exploit", "exemplo.com", "explorar", explodir)
    assert r["estado"] == "BLOCKED" and "RuntimeError" in r["motivo"]


def test_registro_audita_despachos():
    trilha = []
    o = Orquestrador(roe={"exemplo.com"}, registro=lambda a, ac: trilha.append((a, ac)))
    o.task("recon", "exemplo.com", "mapear", lambda a, o_: {"estado": "OBSERVATIONS"})
    assert trilha and trilha[0][0] == "exemplo.com"


def test_opplan_dependencias():
    p = OPPLAN()
    a = p.add("recon externo")
    b = p.add("exploit apos recon", depende_de=[a])
    assert [o.id for o in p.prontos()] == [a]
    p.completar(a, "ok")
    assert [o.id for o in p.prontos()] == [b]
    assert p.versao >= 3, "cada mudanca versiona o plano"


def test_catalogo_tem_especialistas_padrao():
    assert "recon" in ESPECIALISTAS and "exploit" in ESPECIALISTAS


def test_worker_daemon_marca_saida_nao_zero_como_blocked():
    from types import SimpleNamespace
    from blackex_artex.especialistas import construir_despachante_daemon
    import subprocess
    from unittest.mock import patch

    def run(*_args, **_kwargs):
        return SimpleNamespace(returncode=2, stdout="", stderr="falha")

    with patch.object(subprocess, "run", run):
        resultado = construir_despachante_daemon()("https://alvo.example", "recon")

    assert resultado["estado"] == "BLOCKED", resultado
    assert "codigo 2" in resultado["motivo"], resultado


def test_worker_daemon_prende_cli_filhos_ao_perfil():
    import subprocess
    from types import SimpleNamespace
    from unittest.mock import patch
    from agent.runtime_scope import bind_profile_scope
    from blackex_artex.especialistas import PROMPTS, construir_despachante_daemon

    home = os.path.join(tempfile.mkdtemp(), "served-profile")
    os.makedirs(home)
    capturado = {}

    def run(*args, **kwargs):
        capturado["args"] = args
        capturado.update(kwargs)
        return SimpleNamespace(returncode=0, stdout="observacao", stderr="")

    with bind_profile_scope(home):
        with patch.object(subprocess, "run", run):
            resultado = construir_despachante_daemon()(
                "https://alvo.example", "intent_id: 42\nverifier: validar achado")

    assert capturado["env"]["BLACKEX_HOME"] == home, capturado
    assert "intent_id: 42" in capturado["args"][0][-1], capturado
    assert "use esse ID em todo record_fact/report_finding" in capturado["args"][0][-1]
    assert PROMPTS["verifier"] in capturado["args"][0][-1], capturado
    assert PROMPTS["recon"] not in capturado["args"][0][-1], capturado
    assert "blackex_verify_sqli" in capturado["args"][0][-1]
    assert "proof_traffic_ids" in capturado["args"][0][-1]
    assert "blackex_attach_evidence" in capturado["args"][0][-1]
    assert "Nunca chame blackex_prove_goal diretamente" in capturado["args"][0][-1]
    assert resultado == {"estado": "OBSERVATIONS", "notas": "observacao"}, resultado


def test_tool_task_passa_prompt_do_especialista_escolhido():
    from unittest.mock import patch
    from blackex_artex.integracao import BlackexRuntime
    from blackex_artex.especialistas import PROMPTS

    runtime = BlackexRuntime()
    runtime.grafo.escopo("allow", "alvo.example")
    capturado = {}

    def delegate_task(**kwargs):
        capturado.update(kwargs)
        return '{"results":[{"status":"completed","summary":"verificado"}]}'

    with patch("agent.subagents.spawn.delegate_task", delegate_task):
        resposta = runtime.tool_task(
            "verifier", "api.alvo.example", "verificar achado", parent_agent=object())

    assert "verifier" in capturado["goal"]
    assert PROMPTS["verifier"] in capturado["context"]
    assert PROMPTS["recon"] not in capturado["context"]
    assert '"estado": "OBSERVATIONS"' in resposta


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    falhas = 0
    for fn in fns:
        try:
            fn(); print(f"PASS {fn.__name__}")
        except AssertionError as e:
            falhas += 1; print(f"FAIL {fn.__name__}: {e}")
        except Exception as e:
            falhas += 1; print(f"ERROR {fn.__name__}: {type(e).__name__}: {e}")
    print(f"{len(fns)-falhas}/{len(fns)} pass")
    sys.exit(1 if falhas else 0)
