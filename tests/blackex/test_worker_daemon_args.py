from blackex_artex.worker_daemon import _parse_args


def test_worker_daemon_reads_target_after_budget_arguments():
    args = _parse_args([
        "7", "/tmp/blackex.db", "5000", "25", "180", "https://api.example/v1",
    ])

    assert args.goal_id == 7
    assert args.db == "/tmp/blackex.db"
    assert args.tokens == 5000
    assert args.steps == 25
    assert args.segundos == 180
    assert args.alvo == "https://api.example/v1"
