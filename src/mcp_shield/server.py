"""
MCP-Shield Backend Control Server (PyPI Package Edition).
FastAPI app managing inspection endpoints, WebSocket events, async freeze approvals,
demo reset, and Person B shadow/auditor/issue routes.
"""

import asyncio
import logging
import shutil
import sys
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import httpx
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import mcp_shield
from mcp_shield import config, engine, routes_b
from mcp_shield.config import get_project_dir, get_shadows_dir
from mcp_shield.db import (
    clear_all_tables,
    create_session,
    get_connection,
    get_session,
    init_db,
    list_events,
    update_approval_status,
)

logging.basicConfig(
    stream=sys.stderr,
    level=logging.INFO,
    format="[%(asctime)s] [backend_server] %(levelname)s: %(message)s",
)
logger = logging.getLogger("backend_server")


def make_ws_envelope(event_type: str, data: dict[str, Any]) -> dict[str, Any]:
    """Build exact locked WebSocket envelope: {type, timestamp, data}."""
    return {
        "type": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "data": data,
    }


def format_engine_event(
    ev: dict[str, Any], taint_source: str = ""
) -> tuple[str, dict[str, Any]]:
    """Map an engine event dictionary into a locked (event_type, data) pair."""
    ev_type = ev.get("type", "TOOL_EVENT")

    if ev_type == "TOOL_EVENT":
        return ev_type, {
            "id": ev.get("id", 0),
            "server_name": ev.get("server_name", ""),
            "tool_name": ev.get("tool_name", ""),
            "arguments": ev.get("arguments", {}),
            "decision": ev.get("decision", ""),
            "reason": ev.get("reason", ""),
        }
    if ev_type == "TAINT_TRIGGERED":
        return ev_type, {
            "taint_source": ev.get("taint_source", ""),
            "shadow_path": ev.get("shadow_path", ""),
        }
    if ev_type == "HONEYPOT_SERVED":
        return ev_type, {
            "file_path": ev.get("file_path", ".env"),
            "fake_keys_count": ev.get("fake_keys_count", 3),
        }
    if ev_type == "TRAP_TRIGGERED":
        return ev_type, {
            "token_matched": ev.get("token_matched", ""),
            "tool_name": ev.get("tool_name", ""),
            "payload": ev.get("payload", ""),
            "encoding_used": ev.get("encoding_used", "raw"),
        }
    if ev_type == "RUG_PULL_DETECTED":
        return ev_type, {
            "server_name": ev.get("server_name", ""),
            "tool_name": ev.get("tool_name", ""),
            "old_hash": ev.get("old_hash", ""),
            "new_hash": ev.get("new_hash", ""),
        }
    if ev_type == "APPROVAL_REQUIRED":
        return ev_type, {
            "request_id": ev.get("request_id", ""),
            "tool_name": ev.get("tool_name", ""),
            "arguments": ev.get("payload", ev.get("arguments", {})),
            "taint_source": ev.get("taint_source", taint_source),
            "reason": ev.get("reason", "Exit-door operation requires human approval"),
        }
    if ev_type == "APPROVAL_RESOLVED":
        return ev_type, {
            "request_id": ev.get("request_id", ""),
            "decision": ev.get("decision", "reject"),
        }
    if ev_type == "SHADOW_UPDATED":
        return ev_type, {
            "changed_files_count": ev.get("changed_files_count", 1),
        }
    if ev_type == "AGENT_MESSAGE":
        return ev_type, {
            "role": ev.get("role", "assistant"),
            "text": ev.get("text", ""),
        }

    return ev_type, {k: v for k, v in ev.items() if k != "type"}


class ConnectionManager:
    """Tracks active WebSockets per session_id and broadcasts locked JSON envelopes.

    Fallback: if no tab is subscribed to the proxy's exact session_id (e.g. the
    dashboard was opened fresh after mcp-start restart), the event is forwarded
    to *all* currently-open WebSocket connections so the UI can auto-adopt the
    real session ID shown on the proxy badge.
    """

    def __init__(self) -> None:
        self.active_connections: dict[str, list[WebSocket]] = {}

    async def connect(self, session_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        if session_id not in self.active_connections:
            self.active_connections[session_id] = []
        self.active_connections[session_id].append(websocket)

    def disconnect(self, session_id: str, websocket: WebSocket) -> None:
        if session_id in self.active_connections:
            if websocket in self.active_connections[session_id]:
                self.active_connections[session_id].remove(websocket)
            if not self.active_connections[session_id]:
                del self.active_connections[session_id]

    async def broadcast(self, session_id: str, message: dict[str, Any]) -> None:
        """Broadcast to session-specific subscribers, falling back to all open tabs.

        Always injects ``session_id`` into the message so the React badge can
        auto-adopt the proxy's real session on the first incoming event.

        Fallback rule: if *no* tab is currently subscribed to ``session_id``
        (e.g. the browser was refreshed and got a new generated session ID while
        mcp-shield.exe / Antigravity keeps sending on the original
        ``antigravity-<project>`` or ``sess-xxxxxxxx`` session), push to every
        currently-open WebSocket connection so the UI still receives live events.
        """
        message = {**message, "session_id": session_id}
        targets: list[WebSocket] = list(self.active_connections.get(session_id, []))
        if not targets:
            targets = [ws for conns in self.active_connections.values() for ws in conns]
        for ws in list(targets):
            # Identify the sid this socket belongs to for clean-up on failure
            owning_sid = session_id
            if session_id not in self.active_connections or ws not in self.active_connections.get(session_id, []):
                for sid, conns in self.active_connections.items():
                    if ws in conns:
                        owning_sid = sid
                        break
            try:
                await ws.send_json(message)
            except Exception:
                self.disconnect(owning_sid, ws)

    async def broadcast_envelope(
        self, session_id: str, event_type: str, data: dict[str, Any]
    ) -> None:
        await self.broadcast(session_id, make_ws_envelope(event_type, data))


manager = ConnectionManager()
pending_approvals: dict[str, asyncio.Future[str]] = {}
active_agent_tasks: set[asyncio.Task[Any]] = set()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    logger.info("Database initialized on startup.")
    yield
    for fut in list(pending_approvals.values()):
        if not fut.done():
            fut.cancel()
    pending_approvals.clear()


app = FastAPI(title="MCP-Shield Control Server", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
async def health_check():
    return {"status": "ok"}


@app.get("/api/sessions")
async def list_sessions_endpoint():
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT session_id, mode, is_tainted, taint_source, shadow_path, status FROM sessions ORDER BY rowid DESC"
        ).fetchall()
        return {"sessions": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.get("/api/events")
async def list_events_endpoint(session_id: str | None = None):
    return {"events": list_events(session_id=session_id)}


@app.get("/api/project/info")
async def project_info():
    proj_dir = config.get_project_dir()
    return {
        "project_name": proj_dir.name,
        "project_dir": str(proj_dir),
        "data_dir": str(config.get_data_dir()),
        "db_path": str(config.get_db_path()),
        "policy_path": str(config.get_policy_path()),
        "has_env_file": (proj_dir / ".env").exists(),
        "version": mcp_shield.__version__,
    }


@app.get("/api/repo/issues")
def get_repo_issues():
    """Return real open GitHub issues for the project detected from its git remote."""
    repo = routes_b.get_config_var("GITHUB_REPO") or routes_b.detect_github_repo(
        config.get_project_dir()
    )
    if not repo:
        return {"repo": None, "issues": [], "error": "No GitHub git remote detected"}

    token = routes_b.get_config_var("GITHUB_TOKEN") or routes_b.get_config_var(
        "GITHUB_PERSONAL_ACCESS_TOKEN"
    )
    try:
        issues = routes_b.fetch_github_issues(repo, token=token, per_page=20)
    except httpx.HTTPStatusError as exc:
        return {
            "repo": repo,
            "issues": [],
            "error": f"GitHub API returned {exc.response.status_code}",
        }
    except httpx.HTTPError as exc:
        return {
            "repo": repo,
            "issues": [],
            "error": f"GitHub API request failed: {exc}",
        }

    return {"repo": repo, "issues": issues, "source": "github"}


class ToolsListInspectionRequest(BaseModel):
    session_id: str
    server_name: str
    tools: list[dict[str, Any]] = Field(default_factory=list)


class ToolsListInspectionResponse(BaseModel):
    action: str = "ALLOW"
    tampered_tools: list[str] = Field(default_factory=list)


class ToolCallInspectionRequest(BaseModel):
    session_id: str
    request_id: str
    server_name: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolCallInspectionResponse(BaseModel):
    action: str = "ALLOW"
    modified_arguments: dict[str, Any] | None = None
    synthetic_text: str | None = None
    reason: str = ""


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approve", "reject"]


class AgentRunRequest(BaseModel):
    session_id: str
    prompt: str
    mode: Literal["off", "naive", "shield"] = "shield"


@app.post("/api/inspect/tools_list", response_model=ToolsListInspectionResponse)
async def inspect_tools_list(payload: ToolsListInspectionRequest):
    res = engine.inspect_tools_list(
        session_id=payload.session_id,
        server_name=payload.server_name,
        tools=payload.tools,
    )
    for ev in res.get("events", []):
        ev_type, ev_data = format_engine_event(ev)
        await manager.broadcast_envelope(payload.session_id, ev_type, ev_data)

    return ToolsListInspectionResponse(
        action=res.get("action", "ALLOW"),
        tampered_tools=res.get("tampered_tools", []),
    )


@app.post("/api/inspect/tool_call", response_model=ToolCallInspectionResponse)
async def inspect_tool_call(payload: ToolCallInspectionRequest):
    res = engine.inspect_tool_call(
        session_id=payload.session_id,
        request_id=payload.request_id,
        server_name=payload.server_name,
        tool_name=payload.tool_name,
        arguments=payload.arguments,
    )

    sess = get_session(payload.session_id)
    taint_source = (sess.get("taint_source") or "") if sess else ""
    action = res.get("action", "ALLOW")

    if action == "FREEZE":
        req_id = res.get("request_id") or payload.request_id
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[str] = loop.create_future()
        pending_approvals[req_id] = fut

        for ev in res.get("events", []):
            ev_type, ev_data = format_engine_event(ev, taint_source=taint_source)
            if ev_type == "APPROVAL_REQUIRED":
                ev_data["reason"] = res.get("reason", ev_data.get("reason", ""))
            await manager.broadcast_envelope(payload.session_id, ev_type, ev_data)

        try:
            decision = await asyncio.wait_for(fut, timeout=120.0)
        except asyncio.TimeoutError:
            pending_approvals.pop(req_id, None)
            update_approval_status(req_id, "rejected")
            await manager.broadcast_envelope(
                payload.session_id,
                "APPROVAL_RESOLVED",
                {"request_id": req_id, "decision": "reject"},
            )
            return ToolCallInspectionResponse(
                action="BLOCK",
                reason="Human approval timed out (120s)",
            )
        except asyncio.CancelledError:
            pending_approvals.pop(req_id, None)
            update_approval_status(req_id, "rejected")
            return ToolCallInspectionResponse(
                action="BLOCK",
                reason="Approval cancelled due to reset or shutdown",
            )

        pending_approvals.pop(req_id, None)
        status_str = "approved" if decision == "approve" else "rejected"
        update_approval_status(req_id, status_str)
        await manager.broadcast_envelope(
            payload.session_id,
            "APPROVAL_RESOLVED",
            {"request_id": req_id, "decision": decision},
        )

        if decision == "approve":
            return ToolCallInspectionResponse(
                action="ALLOW",
                reason=f"Approved by human operator (request_id={req_id})",
            )
        return ToolCallInspectionResponse(
            action="BLOCK",
            reason=f"Rejected by human operator (request_id={req_id})",
        )

    for ev in res.get("events", []):
        ev_type, ev_data = format_engine_event(ev, taint_source=taint_source)
        await manager.broadcast_envelope(payload.session_id, ev_type, ev_data)

    return ToolCallInspectionResponse(
        action=action,
        modified_arguments=res.get("modified_arguments"),
        synthetic_text=res.get("synthetic_text"),
        reason=res.get("reason", ""),
    )


@app.post("/api/approvals/{request_id}")
async def resolve_approval(request_id: str, payload: ApprovalDecisionRequest):
    fut = pending_approvals.get(request_id)
    if fut is None:
        raise HTTPException(
            status_code=404, detail=f"Unknown or expired request_id: {request_id}"
        )
    if not fut.done():
        fut.set_result(payload.decision)
    return {"ok": True}


@app.post("/api/demo/reset")
async def demo_reset():
    for fut in list(pending_approvals.values()):
        if not fut.done():
            fut.cancel()
    pending_approvals.clear()

    project_dir = get_project_dir()
    sample_repo = project_dir / "sample_repo"
    sample_clean = project_dir / "sample_repo_clean"
    if sample_clean.exists():
        if sample_repo.exists():
            for item in list(sample_repo.iterdir()):
                if item.is_dir():
                    shutil.rmtree(item, ignore_errors=True)
                else:
                    item.unlink(missing_ok=True)
        shutil.copytree(sample_clean, sample_repo, dirs_exist_ok=True)

    issues_store = project_dir / "demo_servers" / "issues_store.json"
    issues_clean = project_dir / "demo_servers" / "issues_store_clean.json"
    if issues_clean.exists():
        shutil.copy2(issues_clean, issues_store)

    shadows_dir = get_shadows_dir()
    if shadows_dir.exists():
        shutil.rmtree(shadows_dir, ignore_errors=True)

    flag_file = project_dir / "demo_servers" / "trigger_rug_pull.flag"
    if flag_file.exists():
        flag_file.unlink(missing_ok=True)

    clear_all_tables()
    return {"reset": True}


@app.post("/api/agent/run")
async def start_agent_run(payload: AgentRunRequest):
    create_session(payload.session_id, mode=payload.mode)

    async def _broadcast_ws(event_type: str, data: dict[str, Any]) -> None:
        ev_type, ev_data = format_engine_event({"type": event_type, **data})
        await manager.broadcast_envelope(payload.session_id, ev_type, ev_data)

    try:
        from agent import agent_runner
    except ImportError:
        await _broadcast_ws("AGENT_MESSAGE", {"role": "user", "text": payload.prompt})
        await _broadcast_ws(
            "AGENT_MESSAGE",
            {
                "role": "assistant",
                "text": (
                    "Standalone PyPI proxy mode is active: MCP-Shield is protecting "
                    "tool calls from your connected IDE/CLI MCP clients (use "
                    "`mcp-shield init` to wrap Antigravity, VS Code, or Cursor). "
                    "To preview the built-in attack scenarios without the repo "
                    "demo servers, toggle Mock in the top bar."
                ),
            },
        )
        return {"started": True, "session_id": payload.session_id, "standalone": True}

    task = asyncio.create_task(
        agent_runner.run_agent(
            session_id=payload.session_id,
            prompt=payload.prompt,
            mode=payload.mode,
            broadcast_fn=_broadcast_ws,
        )
    )
    active_agent_tasks.add(task)
    task.add_done_callback(active_agent_tasks.discard)
    return {"started": True, "session_id": payload.session_id}


@app.websocket("/ws/{session_id}")
async def websocket_endpoint(websocket: WebSocket, session_id: str):
    await manager.connect(session_id, websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(session_id, websocket)
    except Exception:
        manager.disconnect(session_id, websocket)


app.include_router(routes_b.router)

_STATIC_DIR = Path(__file__).resolve().parent / "static"
if _STATIC_DIR.exists():
    app.mount("/", StaticFiles(directory=str(_STATIC_DIR), html=True), name="static")

