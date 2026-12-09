import json

from agentlure import tokens
from agentlure.cli import main


def test_cli_full_cycle(repo, capsys):
    assert main(["plan", str(repo)]) == 0
    assert "Rien n'a été écrit" in capsys.readouterr().out

    assert main(["plan", str(repo), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [lure["lure"] for lure in data["lures"]] == ["L2", "L4", "L6", "L8", "RULE"]

    assert main(["deploy", str(repo)]) == 0
    assert "5 leurres posés" in capsys.readouterr().out

    assert main(["deploy", str(repo)]) == 1
    assert "déjà posés" in capsys.readouterr().err

    assert main(["status", str(repo)]) == 0
    assert "[L2]" in capsys.readouterr().out

    assert main(["identify", "--repo", str(repo), str(repo / ".env.example")]) == 0
    assert "leurre L2" in capsys.readouterr().out

    assert main(["remove", str(repo)]) == 0
    assert "5 leurres retirés" in capsys.readouterr().out

    assert main(["status", str(repo)]) == 0
    assert "Aucun leurre" in capsys.readouterr().out


def test_identify_from_argument(capsys):
    secret = tokens.make_secret(tokens.new_token_id())
    assert main(["identify", f"token={secret}"]) == 0
    assert "secret AgentLure" in capsys.readouterr().out
    assert main(["identify", "nothing here"]) == 1


def test_later_commands_say_when(capsys):
    assert main(["alerts"]) == 2
    assert "v0.4" in capsys.readouterr().err


def test_remove_without_lures(repo, capsys):
    assert main(["remove", str(repo)]) == 1
    assert "aucun leurre" in capsys.readouterr().err


def test_cli_workstation_cycle(tmp_path, capsys):
    home = tmp_path / "home"
    home.mkdir()
    assert main(["deploy", "--pack", "workstation", str(home), "--ssh-port", "2022"]) == 0
    out = capsys.readouterr().out
    assert "[L1]" in out and "[L3]" in out and "[L7]" in out
    assert main(["status", "--pack", "workstation", str(home)]) == 0
    assert "[L3]" in capsys.readouterr().out
    assert main(["identify", str(home / ".aws" / "credentials")]) == 0
    assert "clé cloud AgentLure" in capsys.readouterr().out
    assert main(["remove", "--pack", "workstation", str(home)]) == 0
    assert list(home.iterdir()) == []


def test_serve_refuses_busy_port(capsys):
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        assert main(["serve", "--port", str(port), "--ssh-port", "0"]) == 1
    assert "impossible d'ouvrir un port" in capsys.readouterr().err
