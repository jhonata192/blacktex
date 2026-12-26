"""O daemon do engajamento (o 'server de fundo' do ARTEX no Blackex).

O loop fechado roda em um PROCESSO PERSISTENTE (nao em threads do chat):
`blackex_start_engagement` cria o processo desanexado (start_new_session),
que roda o engine ate o goal ser provado ou o budget esgotar. O chat
despacha e acompanha pelo grafo (que e compartilhado via SQLite).

Uso: .venv/bin/python -m blackex_artex.worker_daemon <goal_id> <db> [tokens] [steps] [segundos]
"""
from __future__ import annotations

import os
import signal
import sys
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class WorkerArgs:
    goal_id: int
    db: str
    tokens: int
    steps: int
    segundos: float
    alvo: str


def _parse_args(argv: list[str]) -> WorkerArgs:
    from blackex_constants import get_blackex_home

    return WorkerArgs(
        goal_id=int(argv[0]) if len(argv) > 0 else 0,
        db=argv[1] if len(argv) > 1 else str(
            get_blackex_home() / "blackex_grafos.db"),
        tokens=int(argv[2]) if len(argv) > 2 else 0,
        steps=int(argv[3]) if len(argv) > 3 else 0,
        segundos=float(argv[4]) if len(argv) > 4 else 0.0,
        alvo=argv[5] if len(argv) > 5 else "",
    )


def main() -> None:
    # o guardiao do sinal: SIGTERM/SIGHUP do grupo do pai (o timeout do cli
    # mata o grupo) NAO matam o daemon — o engine relanca em 3s
    signal.signal(signal.SIGTERM, lambda s, f: None)
    signal.signal(signal.SIGHUP, lambda s, f: None)

    args = _parse_args(sys.argv[1:])

    from .grafo import GrafoBlackex
    from .engine import Engine, EngineConfig
    from .orcamento import BudgetLedger
    from .especialistas import construir_despachante_daemon

    ledger = BudgetLedger(
        tokens_max=args.tokens if args.tokens > 0 else 5_000_000,
        steps_max=args.steps if args.steps > 0 else 100_000,
        segundos_max=args.segundos if args.segundos > 0 else None)
    eng = Engine(GrafoBlackex(args.db),
                 EngineConfig(intervalo_s=2.0),
                 ledger=ledger,
                 modo_worker="fundo",
                 despachante=construir_despachante_daemon(),
                 alvo_engajamento=args.alvo)
    try:
        est = eng.rodar(args.goal_id)
    except Exception as e:
        print(f"[daemon] erro no start: {type(e).__name__}: {e}", flush=True)
        eng.g.finalizar_engajamento(
            args.goal_id, "failed", f"engine start falhou: {type(e).__name__}: {e}")
        return
    # o daemon vive ate o loop terminar (goal provado/budget) ou 24h de teto
    teto = time.monotonic() + 24 * 3600
    motivo_fim = "teto de 24h"
    while est is not None and not est.parada.is_set() \
            and time.monotonic() < teto:
        time.sleep(5)
        # o STEER do operador (o padrao steer_work do ARTEX): aplicado AQUI,
        # no loop do daemon — goal novo/intente/parar chegam pelo grafo e o
        # engine aplica na proxima rodada
        try:
            eng._rodada(est)
        except Exception as e:
            print(f"[daemon] rodada falhou: {type(e).__name__}: {e}", flush=True)
        try:
            goals = eng.g.overview()["goals"]
        except Exception as e:
            print(f"[daemon] erro no loop: {type(e).__name__}: {e}", flush=True)
            continue
        if goals and all(g["estado"] == "provado" for g in goals):
            motivo_fim = "todos os goals provados (fim natural)"
            break
        if not ledger.permitido():
            motivo_fim = (f"orcamento esgotado "
                          f"[tokens={ledger.tokens_usados}/{ledger.tokens_max} "
                          f"steps={ledger.steps_usados}/{ledger.steps_max} "
                          f"seg_max={ledger.segundos_max}]")
            break
        if (ledger.tokens_usados or ledger.steps_usados) % 1 == 0 and False:
            print(f"[daemon] ledger {ledger.resumo()}", flush=True)
        # plato: nada novo emerge — wrap-up e fim (o ARTEX encerra no
        # "already covered"; nao idela queimando recursos)
        from .paridade import has_pending_intents, round_acceptance
        from blackex_artex.planner_worker import Decisao
        if (not has_pending_intents(eng.g)
                and round_acceptance(eng.g, Decisao()) is None):
            motivo_fim = "plato: superficie coberta, goal nao provado (wrap-up)"
            break
        # GUARDIAO (o padrao e75dff4 do meprotect + Engine.Run do ARTEX):
        # se o thread do engine morreu (sinal externo, excecao nao vista),
        # RELANCA em 3s em vez de sair. O daemon so sai pelos fins legitimos
        # (goals provados, orcamento, plato, parada, teto 24h).
        vivos = [t for t in eng._threads if t.is_alive()]
        if not vivos:
            print("[daemon] o engine morreu — relancando em 3s (guardiao)",
                  flush=True)
            time.sleep(3)
            novo_est = eng.rodar(args.goal_id)
            if novo_est is not None:
                est = novo_est
            continue
    goals = eng.g.overview()["goals"]
    if goals and all(g["estado"] == "provado" for g in goals):
        estado_fim = "completed"
    elif est is not None and est.parada.is_set():
        estado_fim = "stopped"
        motivo_fim = "engajamento parado pelo operador"
    else:
        estado_fim = "incomplete"
    eng.g.finalizar_engajamento(args.goal_id, estado_fim, motivo_fim)
    print(f"[daemon] fim: {estado_fim}: {motivo_fim}", flush=True)
    # HACKBOT (o auto-melhora do RedBot/ARTEX knowledge): o fim do
    # engajamento escreve as licoes no pack — o que funcionou fica
    # promovido, o que falhou 3x vai para o evitar. Sem token de LLM.
    try:
        from .hackbot import Hackbot
        hb = Hackbot(args.db)
        from blackex_artex.memoria import contexto_do_alvo
        r_h = hb.auto_melhora("web:site")
        print(f"[daemon] hackbot: {r_h['total']} licoes escritas", flush=True)
    except Exception as e:
        print(f"[daemon] hackbot falhou: {e}", flush=True)
    # notify (padrao notify/ do ARTEX): o operador recebe o fim da tarefa
    # (o gateway entrega multiplataforma; o webhook pelo env)
    try:
        from .notify import entregar
        goals = eng.g.overview()["goals"]
        resumo = "; ".join(f"{g['texto'][:60]}: {g['estado']}" for g in goals) or "sem goals"
        r_n = entregar(f"[Blackex] Engajamento encerrado ({motivo_fim}) — {resumo}",
                       webhook_url=os.getenv("BLACKEX_NOTIFY_WEBHOOK", ""))
        print(f"[daemon] notify: {r_n}", flush=True)
    except Exception as e:
        print(f"[daemon] notify falhou: {e}", flush=True)
    try:
        eng.parar()
    except Exception:
        pass
if __name__ == "__main__":
    main()
