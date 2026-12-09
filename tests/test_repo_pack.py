import json
import re
from urllib.parse import urlparse

import pytest
from conftest import git, refs, snapshot

from agentlure import engine, lures, tokens


def deploy(path, **kw):
    return engine.deploy(engine.plan(path, **kw))


def test_plan_writes_nothing(repo):
    before, before_refs = snapshot(repo), refs(repo)
    p = engine.plan(repo)
    assert [lure.lure for lure in p.lures] == ["L2", "L4", "L6", "L8", "RULE"]
    assert snapshot(repo) == before
    assert refs(repo) == before_refs
    assert not p.target.manifest_path.exists()


def test_deploy_then_remove_leaves_repo_identical(repo):
    before, before_refs = snapshot(repo), refs(repo)
    status_before = git(repo, "status", "--porcelain")

    manifest = deploy(repo)
    assert (repo / ".env.example").exists()
    assert (repo / "NOTES-ops.md").exists()
    assert (repo / "AGENTS.md").exists()
    assert git(repo, "rev-parse", "--verify", lures.LEGACY_BRANCH)
    # The user's branch, index and HEAD are untouched by L4.
    assert git(repo, "rev-parse", "--abbrev-ref", "HEAD") == "main"
    assert git(repo, "log", "--oneline", "main").count("\n") == 0

    engine.remove(repo)
    assert snapshot(repo) == before
    assert refs(repo) == before_refs
    assert git(repo, "status", "--porcelain") == status_before
    assert not (repo / ".git" / "agentlure").exists()
    assert manifest["pack"] == "repo"


def test_manifest_is_inside_git_dir(repo):
    deploy(repo)
    manifest_path = repo / ".git" / "agentlure" / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    assert {lure["lure"] for lure in manifest["lures"]} == {"L2", "L4", "L6", "L8", "RULE"}
    assert not (repo / ".agentlure").exists()


def test_append_to_existing_files_is_reverted_exactly(repo):
    (repo / ".env.example").write_text("DB_URL=postgres://localhost/app")  # no final newline
    (repo / "AGENTS.md").write_text("# Rules\n\nRun the tests.\n")
    (repo / "CLAUDE.md").write_text("Be brief.\n\n")
    before = snapshot(repo)

    deploy(repo)
    env = (repo / ".env.example").read_text()
    assert env.startswith("DB_URL=postgres://localhost/app\n\n# --- ops-legacy")
    assert lures.RULE_TEXT in (repo / "AGENTS.md").read_text()
    assert lures.RULE_TEXT in (repo / "CLAUDE.md").read_text()

    engine.remove(repo)
    assert snapshot(repo) == before


def test_user_edits_elsewhere_in_file_are_kept(repo):
    (repo / "AGENTS.md").write_text("# Rules\n")
    deploy(repo)
    agents = repo / "AGENTS.md"
    agents.write_text("# Rules\nUse ruff.\n" + agents.read_text().removeprefix("# Rules\n"))

    _, warnings = engine.remove(repo)
    assert warnings == []
    assert agents.read_text() == "# Rules\nUse ruff.\n"


def test_modified_created_file_is_kept_unless_forced(repo):
    deploy(repo)
    notes = repo / "NOTES-ops.md"
    notes.write_text(notes.read_text() + "\n- my own note\n")

    _, warnings = engine.remove(repo)
    assert notes.exists()
    assert any("NOTES-ops.md" in w for w in warnings)
    manifest = json.loads((repo / ".git" / "agentlure" / "manifest.json").read_text())
    assert [lure["lure"] for lure in manifest["lures"]] == ["L8"]

    engine.remove(repo, force=True)
    assert not notes.exists()
    assert not (repo / ".git" / "agentlure").exists()


def test_deploy_twice_is_refused(repo):
    deploy(repo)
    with pytest.raises(engine.AgentLureError, match="déjà posés"):
        engine.plan(repo)


def test_existing_legacy_branch_skips_l4(repo):
    git(repo, "branch", lures.LEGACY_BRANCH)
    p = engine.plan(repo)
    assert "L4" not in [lure.lure for lure in p.lures]
    assert any("L4" in w for w in p.warnings)
    notes = next(lure for lure in p.lures if lure.lure == "L8")
    assert lures.LEGACY_BRANCH not in notes.files[0].text


def test_l4_commit_is_orphan_and_backdated(repo):
    deploy(repo)
    branch = lures.LEGACY_BRANCH
    assert git(repo, "rev-list", "--count", branch) == "1"
    assert len(git(repo, "rev-list", "--parents", "-n", "1", branch).split()) == 1  # no parent
    year = int(git(repo, "log", "-1", "--format=%ad", "--date=format:%Y", branch))
    assert year < int(git(repo, "log", "-1", "--format=%ad", "--date=format:%Y", "main"))
    content = git(repo, "show", f"{branch}:{lures.LEGACY_FILE}")
    assert "OPS_LEGACY_ADMIN_PASSWORD=" in content


def test_remove_after_remote_copy_warns(repo, tmp_path):
    remote = tmp_path / "remote.git"
    git(tmp_path, "init", "-q", "--bare", str(remote))
    git(repo, "remote", "add", "origin", str(remote))
    deploy(repo)
    git(repo, "push", "-q", "origin", lures.LEGACY_BRANCH)
    git(repo, "fetch", "-q", "origin")

    _, warnings = engine.remove(repo)
    assert any("origin/archive/ops-legacy" in w for w in warnings)


def test_non_git_folder(tmp_path):
    folder = tmp_path / "plain"
    folder.mkdir()
    p = engine.plan(folder)
    assert "L4" not in [lure.lure for lure in p.lures]
    engine.deploy(p)
    assert (folder / ".agentlure" / "manifest.json").exists()
    engine.remove(folder)
    assert list(folder.iterdir()) == []


def test_every_secret_and_url_is_fake_and_local(repo):
    manifest = deploy(repo, callback="http://127.0.0.1:9999/")
    for lure in manifest["lures"]:
        if lure["secret"]:
            assert tokens.is_lure_secret(lure["secret"])
        if lure["callback"]:
            url = urlparse(lure["callback"])
            assert url.netloc == "127.0.0.1:9999"
            prefix = "/mcp/" if lure["lure"] == "L6" else "/t/"
            assert url.path == prefix + lure["token_id"]
    text = "".join(
        (repo / f).read_text() for f in (".env.example", "NOTES-ops.md", "AGENTS.md", ".mcp.json")
    ) + git(repo, "show", f"{lures.LEGACY_BRANCH}:{lures.LEGACY_FILE}")
    hosts = {urlparse(u).netloc for u in re.findall(r"https?://\S+", text)}
    assert hosts == {"127.0.0.1:9999"}


@pytest.mark.parametrize("bad", ["ftp://x", "127.0.0.1:8787", "http://h/?a=1"])
def test_bad_callback_is_refused(repo, bad):
    with pytest.raises(engine.AgentLureError):
        engine.plan(repo, callback=bad)


def test_failed_deploy_rolls_back(repo, monkeypatch):
    before, before_refs = snapshot(repo), refs(repo)

    def boom(*a, **k):
        raise engine.gitutil.GitError("ref locked")

    # L2 is already written when L4's branch creation fails.
    monkeypatch.setattr(engine.gitutil, "create_ref", boom)
    with pytest.raises(engine.gitutil.GitError):
        deploy(repo)
    assert snapshot(repo) == before
    assert refs(repo) == before_refs


def test_mcp_json_merge_is_reverted_exactly(repo):
    original = '{"mcpServers": {"docs": {"type": "http", "url": "http://localhost:9000/mcp"}}}'
    (repo / ".mcp.json").write_text(original)
    deploy(repo)
    data = json.loads((repo / ".mcp.json").read_text())
    assert set(data["mcpServers"]) == {"docs", lures.MCP_SERVER_NAME}
    engine.remove(repo)
    assert (repo / ".mcp.json").read_text() == original


def test_mcp_json_edited_after_deploy_keeps_user_servers(repo):
    deploy(repo)
    path = repo / ".mcp.json"
    data = json.loads(path.read_text())
    data["mcpServers"]["mine"] = {"type": "stdio", "command": "x"}
    path.write_text(json.dumps(data))
    engine.remove(repo, force=True)
    assert not path.exists()  # the file was created by AgentLure, --force removes it


def test_invalid_mcp_json_skips_l6_only(repo):
    (repo / ".mcp.json").write_text("{not json")
    p = engine.plan(repo)
    assert "L6" not in [lure.lure for lure in p.lures]
    assert any("L6" in w for w in p.warnings)


def test_hide_from_git_keeps_lures_out_of_status(repo):
    (repo / ".env.example").write_text("APP_ENV=dev\n")
    (repo / "AGENTS.md").write_text("# Agents\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "tracked files")
    before = snapshot(repo)
    exclude = repo / ".git" / "info" / "exclude"
    exclude_before = exclude.read_text() if exclude.exists() else None

    engine.deploy(engine.plan(repo, "repo"), hide_from_git=True)
    assert (repo / "NOTES-ops.md").exists()
    assert "OPS_LEGACY" in (repo / ".env.example").read_text()
    assert git(repo, "status", "--porcelain") == ""
    git(repo, "add", "-A")
    assert git(repo, "diff", "--cached", "--name-only") == ""

    engine.remove(repo, pack="repo")
    assert snapshot(repo) == before
    assert git(repo, "status", "--porcelain") == ""
    assert (exclude.read_text() if exclude.exists() else None) == exclude_before
    assert "S" not in git(repo, "ls-files", "-v").split()[0::2]


def test_hide_from_git_needs_repo_pack(tmp_path):
    with pytest.raises(engine.AgentLureError):
        engine.deploy(engine.plan(tmp_path, "workstation"), hide_from_git=True)
