import json

from agentlure import tokens
from agentlure.cli import main


def test_cli_full_cycle(repo, capsys):
    assert main(["plan", str(repo)]) == 0
    assert "Rien n'a été écrit" in capsys.readouterr().out

    assert main(["plan", str(repo), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [lure["lure"] for lure in data["lures"]] == ["L2", "L4", "L8", "RULE"]

    assert main(["deploy", str(repo)]) == 0
    assert "4 leurres posés" in capsys.readouterr().out

    assert main(["deploy", str(repo)]) == 1
    assert "déjà posés" in capsys.readouterr().err

    assert main(["status", str(repo)]) == 0
    assert "[L2]" in capsys.readouterr().out

    assert main(["identify", "--repo", str(repo), str(repo / ".env.example")]) == 0
    assert "leurre L2" in capsys.readouterr().out

    assert main(["remove", str(repo)]) == 0
    assert "4 leurres retirés" in capsys.readouterr().out

    assert main(["status", str(repo)]) == 0
    assert "Aucun leurre" in capsys.readouterr().out


def test_identify_from_argument(capsys):
    secret = tokens.make_secret(tokens.new_token_id())
    assert main(["identify", f"token={secret}"]) == 0
    assert "secret AgentLure" in capsys.readouterr().out
    assert main(["identify", "nothing here"]) == 1


def test_later_commands_say_when(capsys):
    assert main(["watch"]) == 2
    assert "v0.3" in capsys.readouterr().err


def test_remove_without_lures(repo, capsys):
    assert main(["remove", str(repo)]) == 1
    assert "aucun leurre" in capsys.readouterr().err
