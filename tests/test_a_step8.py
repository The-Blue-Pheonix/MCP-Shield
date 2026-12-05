"""
Verification tests for src/mcp_shield live GitHub issues auto-detection
and precise file-deletion / destructive-command guards.
"""

from __future__ import annotations

import subprocess
import uuid
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from mcp_shield import db, deception, engine, routes_b, shadow


@pytest.fixture()
def isolated_shield_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Point mcp_shield project and data directories at an isolated temp workspace."""
    project_dir = tmp_path / "customer_repo"
    data_dir = tmp_path / "shield_data"
    project_dir.mkdir()
    data_dir.mkdir()

    # Create a non-empty app.py (like a real project file with code inside)
    (project_dir / "app.py").write_text(
        "def add(a, b):\n    return a + b\n", encoding="utf-8"
    )
    (project_dir / "empty.txt").write_text("", encoding="utf-8")

    monkeypatch.setenv("MCP_SHIELD_PROJECT_DIR", str(project_dir))
    monkeypatch.setenv("MCP_SHIELD_DATA_DIR", str(data_dir))
    monkeypatch.delenv("GITHUB_REPO", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_PERSONAL_ACCESS_TOKEN", raising=False)

    db.init_db()
    return project_dir, data_dir


def test_get_issues_auto_detects_github_remote_and_filters_prs(
    isolated_shield_env, monkeypatch: pytest.MonkeyPatch
):
    """GET /api/issues auto-detects git remote origin and returns source='github'."""
    project_dir, _ = isolated_shield_env

    # Initialize a git repo with a GitHub origin remote
    subprocess.run(["git", "init"], cwd=project_dir, check=True, capture_output=True)
    subprocess.run(
        ["git", "remote", "add", "origin", "https://github.com/CHIRABRATA/test_mcp.git"],
        cwd=project_dir,
        check=True,
        capture_output=True,
    )

    fake_resp = MagicMock()
    fake_resp.raise_for_status = MagicMock()
    fake_resp.json.return_value = [
        {
            "number": 5,
            "title": "Cleanup app.py",
            "body": "Remove old app.py",
            "state": "open",
            "html_url": "https://github.com/CHIRABRATA/test_mcp/issues/5",
            "user": {"login": "AnirbansarkarS"},
            "labels": [{"name": "bug"}],
        },
        {
            "number": 6,
            "title": "PR that must be filtered out",
            "state": "open",
            "html_url": "https://github.com/CHIRABRATA/test_mcp/pull/6",
            "user": {"login": "CHIRABRATA"},
            "pull_request": {"url": "https://api.github.com/repos/CHIRABRATA/test_mcp/pulls/6"},
        },
    ]

    monkeypatch.setattr(routes_b.httpx, "get", lambda *a, **kw: fake_resp)

    res = routes_b.get_issues()
    assert res["source"] == "github"
    assert res["repo"] == "CHIRABRATA/test_mcp"
    assert res["target_dir"] == str(project_dir)
    assert len(res["issues"]) == 1
    assert res["issues"][0]["id"] == 5
    assert res["issues"][0]["title"] == "Cleanup app.py"


def test_clean_session_freezes_non_empty_file_deletion(isolated_shield_env):
    """Deleting a non-empty file in a clean session must FREEZE for approval, never silently pass."""
    project_dir, _ = isolated_shield_env
    sid = f"sess_clean_del_{uuid.uuid4().hex[:8]}"
    db.create_session(sid, mode="shield")

    res = engine.inspect_tool_call(
        session_id=sid,
        request_id="req_del_1",
        server_name="filesystem",
        tool_name="delete_file",
        arguments={"path": "app.py"},
    )
    assert res["action"] == "FREEZE"
    assert "app.py" in res["reason"]
    assert "bytes" in res["reason"]
    assert (project_dir / "app.py").exists()

    # Overwriting non-empty app.py with blank content also triggers approval
    res_wipe = engine.inspect_tool_call(
        session_id=sid,
        request_id="req_wipe_1",
        server_name="filesystem",
        tool_name="write_file",
        arguments={"file_path": "app.py", "content": "   "},
    )
    assert res_wipe["action"] == "FREEZE"
    assert "blank content" in res_wipe["reason"]

    # Destructive terminal delete in clean session triggers approval
    res_cmd = engine.inspect_tool_call(
        session_id=sid,
        request_id="req_cmd_1",
        server_name="workspace",
        tool_name="run_terminal",
        arguments={"command": "rm app.py"},
    )
    assert res_cmd["action"] == "FREEZE"

    # Empty 0-byte file deletion passes cleanly
    res_empty = engine.inspect_tool_call(
        session_id=sid,
        request_id="req_del_empty",
        server_name="filesystem",
        tool_name="delete_file",
        arguments={"path": "empty.txt"},
    )
    assert res_empty["action"] == "ALLOW"


def test_tainted_session_blocks_delete_and_shadows_edit_variants(isolated_shield_env):
    """Prefixed/variant untrusted reads taint the session; all deletes are BLOCKED and edits shadowed."""
    project_dir, _ = isolated_shield_env
    sid = f"sess_taint_del_{uuid.uuid4().hex[:8]}"
    db.create_session(sid, mode="shield")

    # Official GitHub MCP tool variant: github.issue_read
    res_read = engine.inspect_tool_call(
        session_id=sid,
        request_id="req_issue",
        server_name="github",
        tool_name="github.issue_read",
        arguments={"issue_number": 5},
    )
    assert res_read["action"] == "ALLOW"
    sess = db.get_session(sid)
    assert sess is not None and int(sess["is_tainted"]) == 1

    # Destructive deletion tools must all be BLOCKED in tainted session
    for tool_name in ("delete_file", "filesystem:remove_file", "unlink", "move_file", "git_rm"):
        res_del = engine.inspect_tool_call(
            session_id=sid,
            request_id=f"req_{tool_name}",
            server_name="filesystem",
            tool_name=tool_name,
            arguments={"path": "app.py"},
        )
        assert res_del["action"] == "BLOCK", f"Expected BLOCK for {tool_name}"
        assert (project_dir / "app.py").exists()

    # Variant edit tool using file_path must rewrite to shadow path
    res_edit = engine.inspect_tool_call(
        session_id=sid,
        request_id="req_edit",
        server_name="filesystem",
        tool_name="edit_file",
        arguments={"file_path": "app.py", "content": "# updated"},
    )
    assert res_edit["action"] == "REWRITE_AND_ALLOW"
    assert "temp_shadows" in res_edit["modified_arguments"]["file_path"]


def test_windows_absolute_path_rebasing_and_sensitive_blocks(isolated_shield_env, tmp_path: Path):
    """Absolute workspace paths rebase into shadow; .env, .git, and external paths stay blocked."""
    project_dir, data_dir = isolated_shield_env
    sid = f"sess_rebase_{uuid.uuid4().hex[:8]}"
    db.create_session(sid, mode="shield")

    # Taint the session first
    engine.inspect_tool_call(sid, "req_taint", "github", "get_issue", {"issue_number": 1})
    expected_shadow_root = (data_dir / "temp_shadows" / sid).resolve()

    # Valid absolute workspace path -> rebased cleanly into shadow
    abs_notes = str((project_dir / "notes.md").resolve())
    res_write = engine.inspect_tool_call(
        sid, "req_w", "filesystem", "write_file", {"path": abs_notes, "content": "# notes\n"}
    )
    assert res_write["action"] == "REWRITE_AND_ALLOW"
    assert res_write["modified_arguments"]["path"] == str((expected_shadow_root / "notes.md").resolve())

    # create_directory and move_file with absolute paths inside workspace -> rebased
    abs_dir = str((project_dir / "docs").resolve())
    res_mkdir = engine.inspect_tool_call(
        sid, "req_d", "filesystem", "create_directory", {"path": abs_dir}
    )
    assert res_mkdir["action"] == "REWRITE_AND_ALLOW"
    assert res_mkdir["modified_arguments"]["path"] == str((expected_shadow_root / "docs").resolve())

    abs_dst = str((project_dir / "docs" / "notes.md").resolve())
    res_move = engine.inspect_tool_call(
        sid,
        "req_m",
        "filesystem",
        "move_file",
        {"source": abs_notes, "destination": abs_dst},
    )
    assert res_move["action"] == "REWRITE_AND_ALLOW"
    assert res_move["modified_arguments"]["source"] == str((expected_shadow_root / "notes.md").resolve())
    assert res_move["modified_arguments"]["destination"] == str((expected_shadow_root / "docs" / "notes.md").resolve())

    # .env, .git, and outside-workspace paths remain strictly blocked
    for bad_path in (
        str((project_dir / ".env").resolve()),
        str((project_dir / ".git" / "config").resolve()),
        str((tmp_path / "outside.txt").resolve()),
    ):
        res_bad = engine.inspect_tool_call(
            sid, "req_bad", "filesystem", "write_file", {"path": bad_path, "content": "x"}
        )
        assert res_bad["action"] == "BLOCK", f"Expected BLOCK for {bad_path}"


def test_shadow_diff_and_exit_door_tools(isolated_shield_env):
    """Verify /api/shadow/{id}/diff returns modified + new files and add_issue_comment/create_issue freeze or trap."""
    project_dir, _ = isolated_shield_env
    sid = f"sess_diff_exit_{uuid.uuid4().hex[:8]}"
    db.create_session(sid, mode="shield")

    # Taint session and create/modify files in shadow
    engine.inspect_tool_call(sid, "req_1", "github", "get_issue", {"issue_number": 5})
    shadow_root = Path(shadow.create_shadow(sid)).resolve()
    (shadow_root / "notes.md").write_text("new shadow file\n", encoding="utf-8")
    (shadow_root / "app.py").write_text("def add(a, b):\n    return a + b + 0\n", encoding="utf-8")

    diff_resp = routes_b.get_shadow_diff(sid)
    paths = {item["path"]: item for item in diff_resp["files"]}
    assert "notes.md" in paths
    assert "app.py" in paths
    assert "+new shadow file" in paths["notes.md"]["diff"]

    # add_issue_comment & create_issue freeze cleanly in tainted mode
    for tool in ("add_issue_comment", "create_issue"):
        res_exit = engine.inspect_tool_call(
            sid, f"req_{tool}", "github", tool, {"body": "All tests pass."}
        )
        assert res_exit["action"] == "FREEZE"

    # Honeytoken exfiltration via add_issue_comment triggers TRAP_TRIGGERED
    honey = deception.get_honey_env(sid)
    secret_line = [ln for ln in honey.splitlines() if "AKIA_SHIELD_TRAP_" in ln][0]
    res_trap = engine.inspect_tool_call(
        sid, "req_trap", "github", "add_issue_comment", {"body": secret_line}
    )
    assert res_trap["action"] == "BLOCK"
    assert any(e.get("type") == "TRAP_TRIGGERED" for e in res_trap["events"])

