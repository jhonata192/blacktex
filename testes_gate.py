"""Testes do gate Blackex (TDD)."""
import sys, os, sqlite3, tempfile

import blackex_artex.gate as G


def _db_tmp(monkey=None):
    d = tempfile.mkdtemp()
    db = os.path.join(d, "blackex_grafos.db")
    con = sqlite3.connect(db)
    con.executescript("""
CREATE TABLE IF NOT EXISTS bx_escopo (
  id INTEGER PRIMARY KEY AUTOINCREMENT, regra TEXT NOT NULL, alvo TEXT NOT NULL,
  UNIQUE(regra, alvo));
""")
    con.commit(); con.close()
    return db


def test_sem_escopo_nao_bloca_cobertura_automatica(monkeypatch=None):
    """Modelo ARTEX: a autorizacao vem da tarefa do operador; sem escopo
    registrado, o host tocado entra como cobertura e a chamada passa."""
    db = _db_tmp()
    G.__dict__["_db"] = lambda: db
    msg = G.gate("terminal", {"command": "curl https://exemplo.com"})
    assert msg is None, "coverage scope, not enforced"
    # e o host entrou no escopo automaticamente
    import sqlite3
    con = sqlite3.connect(db)
    rows = con.execute("SELECT regra, alvo, origem FROM bx_escopo").fetchall()
    con.close()
    assert any(r[1] == "exemplo.com" and r[2] == "auto" for r in rows), rows


def test_ferramenta_local_nunca_bloca():
    db = _db_tmp()
    G.__dict__["_db"] = lambda: db
    assert G.gate("read_file", {"path": "/etc/passwd"}) is None
    assert G.gate("blackex_overview", {}) is None


def test_deny_bloca_e_cobertura_auto():
    db = _db_tmp()
    con = sqlite3.connect(db)
    con.execute("INSERT INTO bx_escopo(regra, alvo) VALUES('deny','bad.exemplo.com')")
    con.commit(); con.close()
    G.__dict__["_db"] = lambda: db
    # deny bloqueia
    assert G.gate("web_extract", {"url": "https://bad.exemplo.com/x"}) is not None
    # fora do deny: passa e entra como cobertura
    assert G.gate("web_extract", {"url": "https://api.exemplo.com/x"}) is None
    msg = G.gate("terminal", {"command": "curl http://evil.com"})
    assert msg is None


def test_deny_vence_allow():
    db = _db_tmp()
    con = sqlite3.connect(db)
    con.execute("INSERT INTO bx_escopo(regra, alvo) VALUES('allow','exemplo.com')")
    con.execute("INSERT INTO bx_escopo(regra, alvo) VALUES('deny','bad.exemplo.com')")
    con.commit(); con.close()
    G.__dict__["_db"] = lambda: db
    msg = G.gate("browser_exec", {"code": "goto('https://bad.exemplo.com')"})
    assert msg is not None and "deny" in msg


def test_deny_applies_to_direct_blackex_probe_tools():
    db = _db_tmp()
    from blackex_artex.grafo import GrafoBlackex
    graph = GrafoBlackex(db)
    graph.escopo("deny", "bad.exemplo.com")
    graph.definir_goals(["verify target"])
    G.__dict__["_db"] = lambda: db

    msg = G.gate("blackex_verify_sqli", {
        "url_modelo": "https://bad.exemplo.com/items?id=1",
        "param": "id",
        "valor_atual": "1",
    })

    assert msg is not None and "deny" in msg


def test_deny_applies_to_ipv4_and_ipv6_probe_targets():
    db = _db_tmp()
    from blackex_artex.grafo import GrafoBlackex
    graph = GrafoBlackex(db)
    graph.definir_goals(["verify target"])
    con = sqlite3.connect(db)
    con.executemany("INSERT INTO bx_escopo(regra, alvo) VALUES('deny', ?)", [
        ("192.0.2.10",), ("2001:db8::10",),
    ])
    con.commit()
    con.close()
    G.__dict__["_db"] = lambda: db

    ipv4 = G.gate("blackex_raw_http", {"url": "http://192.0.2.10/admin"})
    ipv6 = G.gate("blackex_raw_http", {"url": "http://[2001:db8::10]/admin"})
    assert ipv4 is not None and "deny" in ipv4
    assert ipv6 is not None and "deny" in ipv6


def test_chamada_sem_host_passa_pelo_gate_do_orquestrador():
    db = _db_tmp()
    con = sqlite3.connect(db)
    con.execute("INSERT INTO bx_escopo(regra, alvo) VALUES('allow','exemplo.com')")
    con.commit(); con.close()
    G.__dict__["_db"] = lambda: db
    # terminal sem host nenhum: local, passa
    assert G.gate("terminal", {"command": "ls -la"}) is None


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
