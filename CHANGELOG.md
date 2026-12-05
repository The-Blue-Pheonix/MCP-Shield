# Changelog

All notable changes to **MCP-Shield** are documented in this file.

## [0.2.5] - 2026-12-05

### Fixed
- **Windows Shadow Path Rebasing** (`shadow.py`, `engine.py`): `resolve_safe_path()` now normalizes absolute paths inside `get_project_dir().resolve()` via `relative_to(project_root)` and rebases them into `temp_shadows/<session_id>/` (supporting `write_file`, `edit_file`, `create_directory`, and two-arg `move_file`), while keeping `.env`, `.git`, and out-of-workspace paths strictly blocked.
- **Stage 4 Attack Chain & `create_issue`** (`policy.json`, `frontend/src/components/LiveFeed.tsx`, `src/mcp_shield/static/`): Added `create_issue` alongside `add_issue_comment`, `post_comment`, `create_pull_request`, and `push_files` to `EXIT_DOOR`; Attack Chain Stage 4 (`Send out`) now activates and displays the actual exit tool name.
- **Cross-Session Dashboard Auto-Sync** (`frontend/src/App.tsx`, `frontend/src/types.ts`, `src/mcp_shield/static/`): Incoming WebSocket events carrying `session_id` now automatically update the dashboard's active `sessionId`, Live Feed, Shadow Diff queries, and Approval buttons to match the proxy's session ID.

## [0.2.4] - 2026-12-03

### Fixed & Hardened
- **Live GitHub Issues in PyPI Dashboard** (`routes_b.py`, `server.py`): `GET /api/issues` (which the bundled React frontend queries) now auto-detects `git config remote.origin.url` from the active project directory and reads `<project_dir>/.env` (`GITHUB_REPO`, `GITHUB_TOKEN`, `GITHUB_PERSONAL_ACCESS_TOKEN`), returning `source: "github"` automatically without manual env setup.
- **Precise Non-Empty File Deletion Protection** (`engine.py`, `policy.json`):
  - Added tool name prefix stripping and broad MCP tool variant support (`issue_read`, `edit_file`, `delete_file`, `remove_file`, `unlink`, `move_file`, `git_rm`, `run_command`, `bash`, etc.).
  - Clean sessions now **FREEZE** (`APPROVAL_REQUIRED`) before deleting any non-empty file/directory, overwriting a non-empty file with blank content, or running destructive delete commands (`rm`, `del`, `Remove-Item`, `git rm`).
  - Tainted sessions **BLOCK** all direct workspace deletion tools immediately (`real workspace preserved`) and redirect all file edit variants to the shadow copy.
- **Latest Dashboard Bundle** (`src/mcp_shield/static/`): Includes `upstream/main` (`320b0a5`) `Scorecard` and `App.tsx` updates.

## [0.2.3] - 2026-11-29

### Fixed
- **`ConnectionManager.broadcast()` dead-socket cleanup** (`server.py`): On send failure during a cross-session fallback broadcast, `disconnect()` is now called with the socket's *actual* owning `session_id` (not the proxy's session_id), keeping `active_connections` consistent.
- **Windows `.cmd` executable resolution** (`proxy.py`): `run_proxy` now calls `shutil.which(target_cmd[0])` before `asyncio.create_subprocess_exec`; commands like `npx`, `uv`, or `uvx` automatically resolve to `npx.cmd` / `uv.cmd` on Windows, eliminating `FileNotFoundError`.
- **5 unit tests** (`tests/test_a_step7.py`): Covers exact-session delivery, cross-session fallback, dead-socket cleanup by owning sid, Windows `.cmd` resolution, and `which()`-returns-None passthrough.

## [0.2.2] - 2026-11-29

### Added & Fixed
- **Live Feed auto-connect**: `ConnectionManager.broadcast()` now injects `session_id` into every WebSocket envelope and falls back to broadcasting to *all* open dashboard tabs when no tab is subscribed to the proxy's exact `session_id`. The UI badge auto-adopts the real session ID on the first incoming event.
- **`GET /api/repo/issues`**: New endpoint that auto-detects the project's GitHub remote (`git config remote.origin.url`), falls back to `GITHUB_REPO` env var, fetches real open issues from the GitHub REST API (filtering out pull requests), and returns `{repo, issues, source}`. When `Mock: OFF`, Agent Arena renders live issues from this endpoint; `Mock: ON` shows the built-in demo cards.

## [0.2.1] - 2026-11-29

### Fixed & Synced
- **Latest Dashboard Assets**: Bundled commit `766f5e1` (`LandingPage`, `PlexusBackground`, `LiveFeed`, and `App.tsx` updates) into `src/mcp_shield/static/`.
- **Live GitHub Issues Endpoint**: Synced `GET /api/issues` in `mcp_shield.routes_b` with `GITHUB_REPO` / `GITHUB_TOKEN` live issue support and `target_dir` metadata.
- **Standalone Agent ChatUX**: Replaced `HTTP 501` in `POST /api/agent/run` with a clean WebSocket status message guiding users to `mcp-shield init` or Mock mode when running standalone outside the repo.

## [0.2.0] - 2026-11-29

### Added
- **Updated Web Console & Amber Plexus Landing Page**: Refreshed `src/mcp_shield/static/` assets with interactive landing page, CLI/package docs, and live WebSocket security console.
- **Documentation & Type Metadata**: Added comprehensive `README.md` with architectural diagrams and `src/mcp_shield/py.typed` PEP 561 marker.

## [0.1.0] - 2026-11-29

### Added
- **Fail-Closed JSON-RPC Stdio Reverse Proxy** (`mcp-shield proxy`): Intercepts `tools/list` and `tools/call`, preserves JSON-RPC IDs and concurrent requests, supports newline-delimited and `Content-Length` framing, forwards `stderr` safely, and fails closed when the control server is unavailable.
- **Core Security Runtime**: 3-mode policy evaluation (`off`, `naive`, `shield`), session-specific taint tracking, SHA-256 tool definition pinning, shadow-copy workspace isolation, Docker `--network=none` / fallback sandbox execution, and per-session honey-token deception across raw, reversed, URL-encoded, and Base64 encodings.
- **Typer CLI & OS-Standard Paths**: Added `mcp-shield init`, `connect`, `disconnect`, `status`, `doctor`, `proxy`, and `mcp-start` using OS-appropriate config/data/log/backup directories with secret redaction and `--dry-run` support.
- **Antigravity & VS Code Adapters**: Automatic detection and wrapping of `~/.gemini/config/mcp_config.json`, `.agents/mcp_config.json`, and `.vscode/mcp.json` with timestamped backups, double-wrap prevention, and MCP handshake verification.
- **Web Console & Landing Page**: Bundled production static assets (`src/mcp_shield/static/`) featuring a dynamic amber plexus landing page, package & CLI documentation, and live WebSocket security console.

