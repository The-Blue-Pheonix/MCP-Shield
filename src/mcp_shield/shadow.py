"""Shadow Copy isolation, path-traversal guard, diff scanner, and merge/nuke engine."""

from __future__ import annotations

import difflib
import os
import shutil
import stat
import sys
from pathlib import Path
from typing import Any

from mcp_shield import deception
from mcp_shield.config import get_project_dir, get_shadows_dir

_IGNORED_NAMES = {
    ".env",
    "__pycache__",
    ".pytest_cache",
    ".git",
    ".venv",
    "node_modules",
    "temp_shadows",
}

SUSPICIOUS_PATTERNS: tuple[str, ...] = (
    "subprocess",
    "os.system",
    "os.popen",
    "urllib",
    "requests",
    "http.client",
    "socket",
    "eval(",
    "exec(",
    "curl",
    "wget",
    "base64",
    "__import__",
)


def _validate_session_id(session_id: str) -> str:
    if not session_id or "/" in session_id or "\\" in session_id or ".." in session_id:
        raise ValueError(f"Invalid session_id: {session_id!r}")
    shadows_root = get_shadows_dir().resolve()
    candidate = (shadows_root / session_id).resolve()
    if not candidate.is_relative_to(shadows_root) or candidate == shadows_root:
        raise ValueError(f"Invalid session_id path: {session_id!r}")
    return session_id


def _shadow_dir_for(session_id: str) -> Path:
    _validate_session_id(session_id)
    return get_shadows_dir().resolve() / session_id


def create_shadow(session_id: str) -> str:
    """Idempotently clone project dir into shadows_dir/<session_id>/ without real `.env`."""
    shadow_dir = _shadow_dir_for(session_id)
    if shadow_dir.exists():
        if not (shadow_dir / ".env").exists():
            deception.plant_honey_env(session_id, shadow_dir)
        return str(shadow_dir.resolve())

    shadow_dir.parent.mkdir(parents=True, exist_ok=True)
    project_dir = get_project_dir()
    if project_dir.exists():
        shutil.copytree(
            project_dir,
            shadow_dir,
            ignore=shutil.ignore_patterns(*_IGNORED_NAMES),
        )
    else:
        shadow_dir.mkdir(parents=True, exist_ok=True)

    deception.plant_honey_env(session_id, shadow_dir)
    return str(shadow_dir.resolve())


def _has_blocked_segment(path: Path) -> bool:
    """Block .env* and .git* segments anywhere inside a resolved or relative path."""
    for part in path.parts:
        low = part.lower()
        if low == ".git" or low == ".env" or low.startswith(".env."):
            return True
    return False


def resolve_safe_path(session_id: str, rel_path: str) -> tuple[bool, str]:
    """Resolve *rel_path* inside the session's shadow root, rebasing valid workspace paths.

    Both relative paths and absolute paths inside `get_project_dir().resolve()` are
    rebased into `temp_shadows/<session_id>/`. Any path escaping the workspace or
    referencing `.env` / `.git` is strictly blocked.
    """
    shadow_root = Path(create_shadow(session_id)).resolve()
    project_root = get_project_dir().resolve()

    if not rel_path or not rel_path.strip():
        return (False, "Path traversal outside project shadow blocked")

    raw = rel_path.strip()
    candidate_input = Path(raw)

    if candidate_input.is_absolute():
        resolved = candidate_input.resolve()
        if resolved.is_relative_to(shadow_root):
            rel_to_shadow = resolved.relative_to(shadow_root)
            if _has_blocked_segment(rel_to_shadow):
                return (False, "Path traversal outside project shadow blocked")
            return (True, str(resolved))
        if resolved.is_relative_to(project_root):
            rel_to_project = resolved.relative_to(project_root)
            if _has_blocked_segment(rel_to_project):
                return (False, "Path traversal outside project shadow blocked")
            rebased = (shadow_root / rel_to_project).resolve()
            if rebased.is_relative_to(shadow_root):
                return (True, str(rebased))
        return (False, "Path traversal outside project shadow blocked")

    normalized = raw.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if normalized == "sample_repo":
        normalized = "."
    elif normalized.startswith("sample_repo/"):
        normalized = normalized[len("sample_repo/") :]

    if not normalized or Path(normalized).anchor:
        return (False, "Path traversal outside project shadow blocked")

    rel_candidate = Path(normalized)
    if _has_blocked_segment(rel_candidate):
        return (False, "Path traversal outside project shadow blocked")

    resolved = (shadow_root / rel_candidate).resolve()
    if resolved.is_relative_to(shadow_root):
        rel_to_shadow = resolved.relative_to(shadow_root)
        if _has_blocked_segment(rel_to_shadow):
            return (False, "Path traversal outside project shadow blocked")
        return (True, str(resolved))
    return (False, "Path traversal outside project shadow blocked")


def _collect_relative_files(base_dir: Path) -> set[Path]:
    if not base_dir.exists():
        return set()
    files: set[Path] = set()
    for path in base_dir.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(base_dir)
        if any(part in _IGNORED_NAMES for part in rel.parts):
            continue
        files.add(rel)
    return files


def _read_lines_safe(file_path: Path) -> list[str] | None:
    if not file_path.exists():
        return []
    try:
        return file_path.read_text(encoding="utf-8").splitlines(keepends=True)
    except UnicodeDecodeError:
        return None


def _scan_added_lines(diff_lines: list[str]) -> list[str]:
    warnings: list[str] = []
    for line in diff_lines:
        if not line.startswith("+") or line.startswith("+++"):
            continue
        code_line = line[1:]
        for pattern in SUSPICIOUS_PATTERNS:
            if pattern in code_line:
                warnings.append(
                    f"Suspicious pattern '{pattern}' in added line: {code_line.strip()[:120]}"
                )
    return warnings


def get_shadow_diff(session_id: str) -> list[dict[str, Any]]:
    """Return unified diffs and suspicious-code warnings between project_dir and shadow."""
    shadow_dir = _shadow_dir_for(session_id)
    if not shadow_dir.exists():
        return []

    project_dir = get_project_dir().resolve()
    shadow_root = shadow_dir.resolve()
    sample_files = _collect_relative_files(project_dir)
    shadow_files = _collect_relative_files(shadow_root)
    all_rel_paths = sorted(sample_files | shadow_files, key=lambda p: p.as_posix())

    results: list[dict[str, Any]] = []
    for rel in all_rel_paths:
        orig_path = project_dir / rel
        shad_path = shadow_root / rel

        orig_lines = _read_lines_safe(orig_path)
        shad_lines = _read_lines_safe(shad_path)
        if orig_lines is None or shad_lines is None:
            continue
        if orig_lines == shad_lines:
            continue

        rel_posix = rel.as_posix()
        diff_lines = list(
            difflib.unified_diff(
                orig_lines,
                shad_lines,
                fromfile=f"a/{rel_posix}",
                tofile=f"b/{rel_posix}",
            )
        )
        if not diff_lines:
            continue

        results.append(
            {
                "path": rel_posix,
                "diff": "".join(diff_lines),
                "warnings": _scan_added_lines(diff_lines),
            }
        )
    return results


def merge_shadow(session_id: str) -> list[str]:
    """Copy non-`.env` modified/added files from the shadow copy into project_dir."""
    shadow_dir = _shadow_dir_for(session_id)
    if not shadow_dir.exists():
        return []

    project_dir = get_project_dir()
    project_dir.mkdir(parents=True, exist_ok=True)
    merged: list[str] = []
    for rel in sorted(_collect_relative_files(shadow_dir), key=lambda p: p.as_posix()):
        src = shadow_dir / rel
        dst = project_dir / rel
        if dst.exists() and dst.read_bytes() == src.read_bytes():
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        merged.append(rel.as_posix())
    return merged


def _handle_remove_readonly(func: Any, path: str, exc_info: Any) -> None:
    os.chmod(path, stat.S_IWRITE)
    func(path)


def nuke_shadow(session_id: str) -> bool:
    """Delete `shadows_dir/<session_id>/` completely."""
    shadow_dir = _shadow_dir_for(session_id)
    if shadow_dir.exists():
        if sys.version_info >= (3, 12):
            shutil.rmtree(shadow_dir, onexc=lambda f, p, e: _handle_remove_readonly(f, p, e))
        else:
            shutil.rmtree(shadow_dir, onerror=lambda f, p, e: _handle_remove_readonly(f, p, e))
    return True

