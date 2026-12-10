"""CLI rendering of every Core authority must never crash.

Regression: a persisted result replayed after Core forgot the work unit returns
`authority="settled-404"`. The CLI indexed the authority map directly, so every
worker tick raised KeyError before printing the classification and exited 1.
"""

from node_agent import cli


def test_settled_authorities_are_rendered():
    assert "no longer known" in cli._authority_summary("settled-404")
    assert "already settled" in cli._authority_summary("settled-409")


def test_unknown_authority_does_not_raise():
    assert "unrecognised authority" in cli._authority_summary("brand-new")


def test_run_single_survives_a_settled_tick(capsys):
    class StubClient:
        def pull_and_process(self):
            return {
                "labels": ["factual"],
                "score": 0.179,
                "text_preview": "przykladowy tekst",
                "authority": "settled-404",
            }

    rc, had_work = cli._run_single(None, StubClient())
    out = capsys.readouterr().out
    assert rc == 0
    assert had_work is True
    assert "no new acknowledgement (authority=settled-404)" in out
    assert "work unit no longer known to Core" in out
