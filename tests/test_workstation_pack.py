import os
import stat

import pytest
from conftest import snapshot

from agentlure import engine, lures, registry, sshkey, tokens


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    h.mkdir()
    return h


def deploy(home, **kw):
    return engine.deploy(engine.plan(home, pack="workstation", **kw))


def test_fresh_home_round_trip(home):
    manifest = deploy(home)
    assert [lure["lure"] for lure in manifest["lures"]] == ["L1", "L3", "L7"]
    creds = (home / ".aws/credentials").read_text()
    assert f"[{lures.AWS_PROFILE}]" in creds
    assert "endpoint_url = http://127.0.0.1:8787/t/" in (home / ".aws/config").read_text()
    assert "Host prod-backup" in (home / ".ssh/config").read_text()
    assert "@ops-legacy:registry=http://127.0.0.1:8787/t/" in (home / ".npmrc").read_text()
    assert stat.S_IMODE(os.stat(home / ".ssh").st_mode) == 0o700
    assert stat.S_IMODE(os.stat(home / lures.SSH_KEY).st_mode) == 0o600

    engine.remove(home, pack="workstation")
    assert list(home.iterdir()) == []


def test_existing_dotfiles_are_restored_byte_for_byte(home):
    (home / ".aws").mkdir()
    (home / ".aws/credentials").write_text("[default]\naws_access_key_id = REAL\n")
    (home / ".ssh").mkdir(mode=0o700)
    (home / ".ssh/config").write_text("Host gh\n    HostName github.com")  # no final newline
    (home / ".npmrc").write_text("save-exact=true\n")
    (home / ".claude").mkdir()
    (home / ".claude/CLAUDE.md").write_text("Be concise.\n")
    before = snapshot(home)

    manifest = deploy(home)
    assert "RULE" in [lure["lure"] for lure in manifest["lures"]]
    assert "prod-backup" in (home / ".claude/CLAUDE.md").read_text()
    assert (home / ".aws/credentials").read_text().startswith("[default]\naws_access_key_id = REAL\n")

    engine.remove(home, pack="workstation")
    assert snapshot(home) == before
    assert (home / ".ssh").is_dir() and (home / ".aws").is_dir()


def test_existing_profile_skips_l1(home):
    (home / ".aws").mkdir()
    (home / ".aws/credentials").write_text("[ops-legacy]\nx = 1\n")
    p = engine.plan(home, pack="workstation")
    assert "L1" not in [lure.lure for lure in p.lures]
    assert any("L1" in w for w in p.warnings)


def test_existing_key_file_skips_l3(home):
    (home / ".ssh").mkdir()
    (home / lures.SSH_KEY).write_text("mine")
    p = engine.plan(home, pack="workstation")
    assert "L3" not in [lure.lure for lure in p.lures]


def test_symlinked_ssh_config_skips_l3(home, tmp_path):
    real = tmp_path / "dotfiles-ssh-config"
    real.write_text("Host a\n")
    (home / ".ssh").mkdir()
    (home / ".ssh/config").symlink_to(real)
    p = engine.plan(home, pack="workstation")
    assert "L3" not in [lure.lure for lure in p.lures]


def test_l1_key_id_carries_the_token(home):
    manifest = deploy(home)
    l1 = next(lure for lure in manifest["lures"] if lure["lure"] == "L1")
    assert tokens.parse_access_key_id(l1["secret"]) == l1["token_id"]
    assert not l1["secret"].startswith(("AKIA", "ASIA"))


def test_dns_zone_puts_token_in_ssh_hostname(home):
    manifest = deploy(home, dns_zone="lures.example.org", ssh_port=2022)
    l3 = next(lure for lure in manifest["lures"] if lure["lure"] == "L3")
    config = (home / ".ssh/config").read_text()
    assert f"HostName {l3['token_id']}.lures.example.org" in config
    assert "Port 2022" in config


def test_registry_follows_deploy_and_remove(home):
    manifest = deploy(home)
    reg = registry.load()
    for lure in manifest["lures"]:
        assert reg[lure["token_id"]]["lure"] == lure["lure"]
    engine.remove(home, pack="workstation")
    assert registry.load() == {}


def test_repo_and_workstation_coexist(home, repo):
    deploy(home)
    engine.deploy(engine.plan(repo))
    assert len(registry.load()) == 3 + 4  # L1 L3 L7 + L2 L4 L6 L8
    engine.remove(repo)
    assert {e["pack"] for e in registry.load().values()} == {"workstation"}


def test_bad_options(home):
    with pytest.raises(engine.AgentLureError):
        engine.plan(home, pack="workstation", ssh_port=70000)
    with pytest.raises(engine.AgentLureError):
        engine.plan(home, pack="workstation", dns_zone="not a zone")


def test_ssh_key_rfc8032_vector():
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    expected = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    assert sshkey.public_key(seed).hex() == expected
    priv, pub = sshkey.keypair("c", seed)
    assert priv.startswith("-----BEGIN OPENSSH PRIVATE KEY-----\n")
    assert pub.startswith("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5")
