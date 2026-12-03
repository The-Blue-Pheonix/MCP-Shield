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

from mcp_shield import db, engine, routes_b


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
