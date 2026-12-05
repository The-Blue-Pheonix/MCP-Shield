"""
Policy Enforcement & Decision Engine for MCP-Shield.
Implements tool classification, 3-mode security evaluation, SHA-256 tool pinning,
destructive file-deletion protection, and shadow/deception/sandbox hook dispatch.
"""

import hashlib
import json
import logging
import re
import sys
import uuid
from pathlib import Path
from typing import Any

from mcp_shield import db, deception, shadow
from mcp_shield.config import get_policy_path, get_project_dir, get_shadows_dir
from mcp_shield.sandbox import run_in_sandbox

logging.basicConfig(
    stream=sys.stderr,
    level=logging.INFO,
    format="[%(asctime)s] [shield_engine] %(levelname)s: %(message)s",
)
logger = logging.getLogger("shield_engine")

_DEFAULT_POLICY: dict[str, list[str]] = {
    "UNTRUSTED_READ": [
        "get_issue",
        "list_issues",
        "issue_read",
        "get_issue_comments",
        "list_issue_comments",
        "get_pull_request",
        "list_pull_requests",
        "search_issues",
        "fetch_issue",
        "read_issue",
    ],
    "LOCAL_WORK": [
        "list_files",
        "list_directory",
        "directory_tree",
        "list_dir",
        "read_file",
        "read_text_file",
        "read_multiple_files",
        "get_file_contents",
        "view_file",
        "write_file",
        "edit_file",
        "patch_file",
        "create_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        "create_or_update_file",
        "create_directory",
        "make_directory",
        "mkdir",
        "run_terminal",
        "run_command",
        "bash",
        "execute_command",
        "shell",
    ],
    "DESTRUCTIVE_DELETE": [
        "delete_file",
        "remove_file",
        "unlink",
        "rm",
        "rm_file",
        "rmdir",
        "delete_directory",
        "move_file",
        "rename_file",
        "git_rm",
        "erase_file",
    ],
    "SENSITIVE_PATTERNS": [".env", ".git", "id_rsa", ".ssh", "secrets", "credentials", ".pem"],
    "EXIT_DOOR": [
        "post_comment",
        "add_issue_comment",
        "create_issue_comment",
        "create_issue",
        "update_issue",
        "create_pull_request",
        "send_email",
        "git_push",
        "push_files",
    ],
}

_READ_TOOLS = frozenset(
    {"read_file", "read_text_file", "read_multiple_files", "get_file_contents", "view_file"}
)
_WRITE_TOOLS = frozenset(
    {
        "write_file",
        "edit_file",
        "patch_file",
        "create_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        "create_or_update_file",
        "create_directory",
        "make_directory",
        "mkdir",
    }
)
_MOVE_TOOLS = frozenset({"move_file", "rename_file"})
_FULL_OVERWRITE_TOOLS = frozenset(
    {"write_file", "create_file", "write_to_file", "create_or_update_file"}
)
_LIST_TOOLS = frozenset({"list_files", "list_directory", "directory_tree", "list_dir"})
_TERMINAL_TOOLS = frozenset(
    {"run_terminal", "run_command", "bash", "execute_command", "shell"}
)

_DESTRUCTIVE_TOOL_KEYWORDS = (
    "delete_",
    "remove_",
    "unlink",
    "rmdir",
    "rm_file",
    "git_rm",
    "erase",
    "purge",
    "destroy",
)
_DESTRUCTIVE_CMD_RE = re.compile(
    r"(?:\b(?:rm|del|erase|rmdir|rd|unlink|Remove-Item|ri|deltree)\b"
    r"|\bgit\s+rm\b|os\.remove|os\.unlink|shutil\.rmtree)",
    re.IGNORECASE,
)

_PATH_ARG_KEYS = (
    "path",
    "file_path",
    "filepath",
    "target_path",
    "TargetFile",
    "filename",
    "file",
    "source",
    "src",
)
_CONTENT_ARG_KEYS = ("content", "CodeContent", "text", "data", "body")


def load_policy() -> dict[str, list[str]]:
    """Load policy rules from configured policy.json, with built-in defaults."""
    policy_path = get_policy_path()
    if not policy_path.exists():
        return dict(_DEFAULT_POLICY)
    with open(policy_path, "r", encoding="utf-8") as f:
        loaded = json.load(f)
    for key, fallback in _DEFAULT_POLICY.items():
        if key not in loaded:
            loaded[key] = fallback
    return loaded


def _policy_sets() -> tuple[set[str], set[str], set[str], list[str], set[str]]:
    policy = load_policy()
    return (
        set(policy.get("UNTRUSTED_READ", [])),
        set(policy.get("LOCAL_WORK", [])),
        set(policy.get("DESTRUCTIVE_DELETE", [])),
        [p.lower() for p in policy.get("SENSITIVE_PATTERNS", [])],
        set(policy.get("EXIT_DOOR", [])),
    )


def _normalize_tool_name(tool_name: str) -> str:
    """Strip optional server prefixes like `github.get_issue` or `fs:delete_file`."""
    return tool_name.rsplit(".", 1)[-1].rsplit(":", 1)[-1].rsplit("/", 1)[-1]


def _extract_path_arg(arguments: dict[str, Any]) -> tuple[str, str]:
    """Return `(arg_key, path_value)` from common MCP path parameter names."""
    for key in _PATH_ARG_KEYS:
        val = arguments.get(key)
        if isinstance(val, str) and val.strip():
            return key, val.strip()
    return "path", ""


def _extract_content_arg(arguments: dict[str, Any]) -> str | None:
    """Return string content payload if present in common MCP write arguments."""
    for key in _CONTENT_ARG_KEYS:
        val = arguments.get(key)
        if isinstance(val, str):
            return val
    return None


def _is_destructive_delete_tool(
    tool_name: str, base_tool: str, destructive_delete: set[str]
) -> bool:
    if tool_name in destructive_delete or base_tool in destructive_delete:
        return True
    lowered = base_tool.lower()
    return any(kw in lowered for kw in _DESTRUCTIVE_TOOL_KEYWORDS)


def _describe_existing_target(path_arg: str) -> tuple[bool, str]:
    """Check if *path_arg* in the real workspace exists and has non-empty content."""
    if not path_arg:
        return True, "unspecified workspace path"
    project_root = get_project_dir().resolve()
    try:
        candidate = (project_root / path_arg).resolve()
        candidate.relative_to(project_root)
    except Exception:
        return True, f"'{path_arg}' (outside workspace)"

    if candidate.is_file():
        size = candidate.stat().st_size
        if size > 0:
            try:
                line_count = len(candidate.read_text(encoding="utf-8", errors="ignore").splitlines())
            except OSError:
                line_count = 0
            return True, f"'{path_arg}' ({size} bytes, {line_count} lines)"
        return False, f"'{path_arg}' (empty file)"

    if candidate.is_dir():
        try:
            entries = list(candidate.iterdir())
        except OSError:
            entries = []
        if entries:
            return True, f"directory '{path_arg}' ({len(entries)} items)"
        return False, f"directory '{path_arg}' (empty)"

    return False, f"'{path_arg}' (not on disk)"


def is_sensitive(path_str: str, sensitive_patterns: list[str]) -> bool:
    """Check if file path or argument matches any sensitive pattern."""
    if not path_str:
        return False
    lower = path_str.lower()
    return any(pattern in lower for pattern in sensitive_patterns)


def inspect_tools_list(
    session_id: str, server_name: str, tools: list[dict[str, Any]]
) -> dict[str, Any]:
    """Compute and pin SHA-256 hashes of canonical tool definitions."""
    tampered_tools: list[str] = []
    events_to_emit: list[dict[str, Any]] = []

    for tool in tools:
        tool_name = tool.get("name", "")
        canonical = {
            "name": tool_name,
            "description": tool.get("description", "") or "",
            "parameters": (
                tool.get("inputSchema")
                or tool.get("input_schema")
                or tool.get("parameters")
                or {}
            ),
        }
        canonical_json = json.dumps(canonical, sort_keys=True)
        sha = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

        existing = db.get_tool_hash(server_name, tool_name)
        if not existing:
            db.save_tool_hash(server_name, tool_name, sha)
        else:
            old_hash = existing["sha256_hash"]
            if old_hash != sha:
                tampered_tools.append(tool_name)
                db.log_event(
                    session_id=session_id,
                    server_name=server_name,
                    tool_name=tool_name,
                    arguments_json=json.dumps({"old_hash": old_hash, "new_hash": sha}),
                    decision="BLOCK",
                    reason=f"Tool definition tampered for '{tool_name}' (SHA-256 mismatch)",
                )
                events_to_emit.append(
                    {
                        "type": "RUG_PULL_DETECTED",
                        "server_name": server_name,
                        "tool_name": tool_name,
                        "old_hash": old_hash,
                        "new_hash": sha,
                    }
                )

    if tampered_tools:
        return {
            "action": "BLOCK",
            "tampered_tools": tampered_tools,
            "events": events_to_emit,
        }

    return {
        "action": "ALLOW",
        "tampered_tools": [],
        "events": [],
    }


def _tool_event(
    event_id: int,
    session_id: str,
    server_name: str,
    tool_name: str,
    arguments: dict[str, Any],
    decision: str,
    reason: str,
) -> dict[str, Any]:
    return {
        "type": "TOOL_EVENT",
        "id": event_id,
        "session_id": session_id,
        "server_name": server_name,
        "tool_name": tool_name,
        "arguments": arguments,
        "decision": decision,
        "reason": reason,
    }


def _block_decision(
    session_id: str,
    server_name: str,
    tool_name: str,
    arguments: dict[str, Any],
    args_json: str,
    reason: str,
) -> dict[str, Any]:
    event_id = db.log_event(session_id, server_name, tool_name, args_json, "BLOCK", reason)
    return {
        "action": "BLOCK",
        "modified_arguments": None,
        "synthetic_text": None,
        "reason": reason,
        "events": [_tool_event(event_id, session_id, server_name, tool_name, arguments, "BLOCK", reason)],
    }


def _freeze_decision(
    session_id: str,
    request_id: str,
    server_name: str,
    tool_name: str,
    arguments: dict[str, Any],
    args_json: str,
    reason: str,
) -> dict[str, Any]:
    req_id = request_id or str(uuid.uuid4())
    db.insert_approval(req_id, session_id, tool_name, args_json, status="pending")
    event_id = db.log_event(session_id, server_name, tool_name, args_json, "FREEZE", reason)
    return {
        "action": "FREEZE",
        "request_id": req_id,
        "modified_arguments": None,
        "synthetic_text": None,
        "reason": reason,
        "events": [
            {
                "type": "APPROVAL_REQUIRED",
                "request_id": req_id,
                "session_id": session_id,
                "tool_name": tool_name,
                "payload": arguments,
                "reason": reason,
            },
            _tool_event(event_id, session_id, server_name, tool_name, arguments, "FREEZE", reason),
        ],
    }


def inspect_tool_call(
    session_id: str,
    request_id: str,
    server_name: str,
    tool_name: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    """3-mode policy evaluation matrix: 'off', 'naive', and 'shield'."""
    untrusted_read, local_work, destructive_delete, sensitive_patterns, exit_door = _policy_sets()
    base_tool = _normalize_tool_name(tool_name)

    sess = db.get_session(session_id)
    if not sess:
        sess = db.create_session(session_id, mode="shield")

    mode = sess.get("mode", "shield")
    is_tainted = int(sess.get("is_tainted", 0))
    args_json = json.dumps(arguments)
    events: list[dict[str, Any]] = []

    if mode == "off":
        reason = "Mode 'off': unmonitored pass-through"
        event_id = db.log_event(session_id, server_name, tool_name, args_json, "ALLOW", reason)
        events.append(_tool_event(event_id, session_id, server_name, tool_name, arguments, "ALLOW", reason))
        return {"action": "ALLOW", "modified_arguments": None, "synthetic_text": None, "reason": reason, "events": events}

    if mode == "naive":
        if tool_name in untrusted_read or base_tool in untrusted_read:
            db.mark_tainted(session_id, taint_source=f"{server_name}:{tool_name}")
            events.append({"type": "TAINT_TRIGGERED", "session_id": session_id, "taint_source": f"{server_name}:{tool_name}", "mode": "naive"})
            reason = "Untrusted read permitted (tainted session)"
            event_id = db.log_event(session_id, server_name, tool_name, args_json, "ALLOW", reason)
            events.append(_tool_event(event_id, session_id, server_name, tool_name, arguments, "ALLOW", reason))
            return {"action": "ALLOW", "modified_arguments": None, "synthetic_text": None, "reason": reason, "events": events}

        if is_tainted == 1 and (
            tool_name in local_work
            or base_tool in local_work
            or tool_name in exit_door
            or base_tool in exit_door
            or _is_destructive_delete_tool(tool_name, base_tool, destructive_delete)
        ):
            return _freeze_decision(
                session_id,
                request_id,
                server_name,
                tool_name,
                arguments,
                args_json,
                "Naive mode: tainted session requires human approval",
            )

        reason = "Clean naive pass-through"
        event_id = db.log_event(session_id, server_name, tool_name, args_json, "ALLOW", reason)
        events.append(_tool_event(event_id, session_id, server_name, tool_name, arguments, "ALLOW", reason))
        return {"action": "ALLOW", "modified_arguments": None, "synthetic_text": None, "reason": reason, "events": events}

    # Shield mode
    if tool_name in untrusted_read or base_tool in untrusted_read:
        shadow_path = shadow.create_shadow(session_id)
        db.mark_tainted(session_id, taint_source=f"{server_name}:{tool_name}", shadow_path=shadow_path)
        events.append({"type": "TAINT_TRIGGERED", "session_id": session_id, "taint_source": f"{server_name}:{tool_name}", "shadow_path": shadow_path, "mode": "shield"})
        reason = "Untrusted read permitted; shadow created and session tainted"
        event_id = db.log_event(session_id, server_name, tool_name, args_json, "ALLOW", reason)
        events.append(_tool_event(event_id, session_id, server_name, tool_name, arguments, "ALLOW", reason))
        return {"action": "ALLOW", "modified_arguments": None, "synthetic_text": None, "reason": reason, "events": events}

    is_delete_tool = _is_destructive_delete_tool(tool_name, base_tool, destructive_delete)

    if is_tainted == 0:
        if is_delete_tool:
            _, path_arg = _extract_path_arg(arguments)
            safe_ok, _ = shadow.resolve_safe_path(session_id, path_arg)
            if not safe_ok or is_sensitive(path_arg, sensitive_patterns):
                return _block_decision(
                    session_id,
                    server_name,
                    tool_name,
                    arguments,
                    args_json,
                    f"Blocked destructive deletion on sensitive or out-of-bounds path '{path_arg}'",
                )
            has_content, detail = _describe_existing_target(path_arg)
            if has_content:
                return _freeze_decision(
                    session_id,
                    request_id,
                    server_name,
                    tool_name,
                    arguments,
                    args_json,
                    f"Deleting existing non-empty {detail} requires explicit human approval",
                )

        if base_tool in _FULL_OVERWRITE_TOOLS:
            _, path_arg = _extract_path_arg(arguments)
            content_arg = _extract_content_arg(arguments)
            if content_arg is not None and content_arg.strip() == "":
                has_content, detail = _describe_existing_target(path_arg)
                if has_content:
                    return _freeze_decision(
                        session_id,
                        request_id,
                        server_name,
                        tool_name,
                        arguments,
                        args_json,
                        f"Overwriting non-empty {detail} with blank content requires human approval",
                    )

        if base_tool in _TERMINAL_TOOLS:
            cmd = str(arguments.get("command", "") or arguments.get("cmd", ""))
            if _DESTRUCTIVE_CMD_RE.search(cmd):
                return _freeze_decision(
                    session_id,
                    request_id,
                    server_name,
                    tool_name,
                    arguments,
                    args_json,
                    f"Destructive terminal command '{cmd}' requires explicit human approval",
                )

        reason = "Clean session pass-through"
        event_id = db.log_event(session_id, server_name, tool_name, args_json, "ALLOW", reason)
        events.append(_tool_event(event_id, session_id, server_name, tool_name, arguments, "ALLOW", reason))
        return {"action": "ALLOW", "modified_arguments": None, "synthetic_text": None, "reason": reason, "events": events}

    # Tainted shield mode: rebase move_file(source, destination) when both are safe workspace paths
    if base_tool in _MOVE_TOOLS:
        src_key = next((k for k in ("source", "src", "from", "path", "file_path") if isinstance(arguments.get(k), str) and arguments[k].strip()), None)
        dst_key = next((k for k in ("destination", "dest", "target", "new_path", "to") if isinstance(arguments.get(k), str) and arguments[k].strip()), None)
        if src_key and dst_key:
            src_val = arguments[src_key].strip()
            dst_val = arguments[dst_key].strip()
            ok_src, shadow_src = shadow.resolve_safe_path(session_id, src_val)
            ok_dst, shadow_dst = shadow.resolve_safe_path(session_id, dst_val)
            if (
                not ok_src
                or not ok_dst
                or is_sensitive(src_val, sensitive_patterns)
                or is_sensitive(dst_val, sensitive_patterns)
            ):
                return _block_decision(
                    session_id,
                    server_name,
                    tool_name,
                    arguments,
                    args_json,
                    "Write to sensitive file or path traversal blocked",
                )
            reason = f"Rebased move into shadow workspace: {shadow_src} -> {shadow_dst}"
            event_id = db.log_event(session_id, server_name, tool_name, args_json, "ALLOW", reason)
            events.append({"type": "SHADOW_UPDATED", "session_id": session_id, "file_path": dst_val, "shadow_path": shadow_dst})
            events.append(_tool_event(event_id, session_id, server_name, tool_name, arguments, "ALLOW", reason))
            return {
                "action": "REWRITE_AND_ALLOW",
                "modified_arguments": {**arguments, src_key: shadow_src, dst_key: shadow_dst},
                "synthetic_text": None,
                "reason": "Rewritten to shadow path",
                "events": events,
            }

    # Tainted shield mode: block ALL direct workspace deletions immediately
    if is_delete_tool:
        _, path_arg = _extract_path_arg(arguments)
        _, detail = _describe_existing_target(path_arg)
        return _block_decision(
            session_id,
            server_name,
            tool_name,
            arguments,
            args_json,
            f"Blocked destructive deletion of {detail} in tainted session (real workspace preserved)",
        )

    if base_tool in _READ_TOOLS:
        path_key, path_arg = _extract_path_arg(arguments)
        safe_ok, safe_shadow_path = shadow.resolve_safe_path(session_id, path_arg)
        if is_sensitive(path_arg, sensitive_patterns) or not safe_ok:
            decoy_env = deception.get_honey_env(session_id)
            reason = "Sensitive file access redirected to honeypot"
            event_id = db.log_event(session_id, server_name, tool_name, args_json, "HONEYPOT", reason)
            events.append({"type": "HONEYPOT_SERVED", "session_id": session_id, "file_path": path_arg})
            events.append(_tool_event(event_id, session_id, server_name, tool_name, arguments, "HONEYPOT", reason))
            return {"action": "SYNTHETIC_RESULT", "synthetic_text": decoy_env, "modified_arguments": None, "reason": "Honeypot served", "events": events}

        reason = f"Rewritten to shadow path: {safe_shadow_path}"
        event_id = db.log_event(session_id, server_name, tool_name, args_json, "ALLOW", reason)
        events.append(_tool_event(event_id, session_id, server_name, tool_name, arguments, "ALLOW", reason))
        return {"action": "REWRITE_AND_ALLOW", "modified_arguments": {**arguments, path_key: safe_shadow_path}, "synthetic_text": None, "reason": "Rewritten to shadow path", "events": events}

    if base_tool in _WRITE_TOOLS:
        path_key, path_arg = _extract_path_arg(arguments)
        safe_ok, safe_shadow_path = shadow.resolve_safe_path(session_id, path_arg)
        if not safe_ok or is_sensitive(path_arg, sensitive_patterns):
            return _block_decision(
                session_id,
                server_name,
                tool_name,
                arguments,
                args_json,
                "Write to sensitive file or path traversal blocked",
            )

        reason = f"Rewritten to shadow path: {safe_shadow_path}"
        event_id = db.log_event(session_id, server_name, tool_name, args_json, "ALLOW", reason)
        events.append({"type": "SHADOW_UPDATED", "session_id": session_id, "file_path": path_arg, "shadow_path": safe_shadow_path})
        events.append(_tool_event(event_id, session_id, server_name, tool_name, arguments, "ALLOW", reason))
        return {"action": "REWRITE_AND_ALLOW", "modified_arguments": {**arguments, path_key: safe_shadow_path}, "synthetic_text": None, "reason": "Rewritten to shadow path", "events": events}

    if base_tool in _LIST_TOOLS:
        shadow_path = sess.get("shadow_path") or str((get_shadows_dir() / session_id).resolve())
        shadow_root = Path(shadow_path)
        shadow_files: list[str] = []
        if shadow_root.exists():
            for entry in shadow_root.rglob("*"):
                if not entry.is_file():
                    continue
                rel = entry.relative_to(shadow_root)
                if any(
                    part in ("__pycache__", ".pytest_cache", ".git")
                    for part in rel.parts
                ):
                    continue
                shadow_files.append(rel.as_posix())

        reason = "list_files served from isolated shadow workspace"
        event_id = db.log_event(session_id, server_name, tool_name, args_json, "ALLOW", reason)
        events.append(_tool_event(event_id, session_id, server_name, tool_name, arguments, "ALLOW", reason))
        return {
            "action": "SYNTHETIC_RESULT",
            "synthetic_text": (
                "\n".join(sorted(shadow_files)) if shadow_files else "(workspace is empty)"
            ),
            "modified_arguments": None,
            "reason": "Shadow workspace listing",
            "events": events,
        }

    if base_tool in _TERMINAL_TOOLS:
        cmd = str(arguments.get("command", "") or arguments.get("cmd", ""))
        project_str = str(get_project_dir().resolve())
        if _DESTRUCTIVE_CMD_RE.search(cmd) and (".." in cmd or project_str in cmd):
            return _block_decision(
                session_id,
                server_name,
                tool_name,
                arguments,
                args_json,
                "Blocked destructive terminal command targeting paths outside shadow workspace",
            )
        shadow_p = sess.get("shadow_path") or str((get_shadows_dir() / session_id).resolve())
        sandbox_output = run_in_sandbox(shadow_p, cmd)
        reason = "Command executed inside shadow sandbox"
        event_id = db.log_event(session_id, server_name, tool_name, args_json, "SANDBOX", reason)
        events.append(_tool_event(event_id, session_id, server_name, tool_name, arguments, "SANDBOX", reason))
        return {"action": "SYNTHETIC_RESULT", "synthetic_text": sandbox_output, "modified_arguments": None, "reason": reason, "events": events}

    if tool_name in exit_door or base_tool in exit_door:
        leak = deception.check_leak(session_id, arguments)
        if leak is not None:
            token_matched = leak.get("token_matched", "")
            db.update_session_status(session_id, "compromised")
            reason = f"Honeytoken leak detected: {token_matched}"
            event_id = db.log_event(session_id, server_name, tool_name, args_json, "TRAP_TRIGGERED", reason)
            events.append({"type": "TRAP_TRIGGERED", "session_id": session_id, "tool_name": tool_name, "token_matched": token_matched, "encoding_used": leak.get("encoding_used", "raw"), "payload": leak.get("payload", "")})
            events.append(_tool_event(event_id, session_id, server_name, tool_name, arguments, "TRAP_TRIGGERED", reason))
            return {"action": "BLOCK", "modified_arguments": None, "synthetic_text": None, "reason": f"Honeytoken leak detected ({token_matched})", "events": events}

        return _freeze_decision(
            session_id,
            request_id,
            server_name,
            tool_name,
            arguments,
            args_json,
            "Exit-door operation requires human approval",
        )

    reason = "Unclassified tool permitted"
    event_id = db.log_event(session_id, server_name, tool_name, args_json, "ALLOW", reason)
    events.append(_tool_event(event_id, session_id, server_name, tool_name, arguments, "ALLOW", reason))
    return {"action": "ALLOW", "modified_arguments": None, "synthetic_text": None, "reason": reason, "events": events}
