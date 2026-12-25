import os
import paramiko
from lab_env import load_env, require_env

load_env()
SIEM_HOST = os.getenv('SIEM_HOST', '192.168.26.155')
SIEM_USER = os.getenv('SIEM_SSH_USER', 'ubuntu')
SIEM_PASS = require_env('SIEM_SSH_PASS')

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
LOCAL_CHARTJS_PATH = os.path.join(SCRIPT_DIR, "..", "soc-backend", "app", "ui", "static", "chart.umd.min.js")

if not os.path.isfile(LOCAL_CHARTJS_PATH):
    raise FileNotFoundError(
        f"Missing self-hosted Chart.js bundle at {LOCAL_CHARTJS_PATH}. "
        "Place chart.umd.min.js in static/ before deploying."
    )

siem = paramiko.SSHClient()
siem.set_missing_host_key_policy(paramiko.AutoAddPolicy())
siem.connect(SIEM_HOST, username=SIEM_USER, password=SIEM_PASS)

NOVA_PROXY_PY = '''import asyncio
import requests
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from typing import Optional
from app.security.authentication import AuthUser
from app.security.authorization import require_viewer

NOVA_BASE_URL = "http://127.0.0.1:8001"
router = APIRouter(prefix="/api/nova", tags=["NOVA AI Proxy"])


class NovaChatIn(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    conversation_id: Optional[str] = None


def _safe_req(method: str, path: str, json_body=None, timeout: float = 10.0):
    return requests.request(method, f"{NOVA_BASE_URL}{path}", json=json_body, timeout=timeout)


@router.get("/health")
async def nova_health(user: AuthUser = Depends(require_viewer)):
    try:
        r = await asyncio.to_thread(_safe_req, "GET", "/health", None, 2.5)
        if r.status_code == 200:
            data = r.json()
            data["degraded"] = not data.get("api_key_configured", False)
            return data
        return {
            "ok": False,
            "service": "nova-waf",
            "status": "degraded",
            "degraded": True,
            "message": f"NOVA tra ve HTTP {r.status_code}. He thong WAF/SOC van hoat dong binh thuong.",
        }
    except Exception:
        return {
            "ok": False,
            "service": "nova-waf",
            "status": "offline",
            "degraded": True,
            "api_key_configured": False,
            "message": "Dich vu NOVA hien dang tat hoac khong phan hoi. Cac chuc nang WAF/SOC, Dashboard va Block/Unblock van hoat dong binh thuong.",
        }


@router.post("/chat")
async def nova_chat(payload: NovaChatIn, user: AuthUser = Depends(require_viewer)):
    try:
        body = {
            "message": payload.message,
            "conversation_id": payload.conversation_id,
            "username": user.username,
        }
        r = await asyncio.to_thread(_safe_req, "POST", "/chat", body, 60.0)
        if r.status_code == 200:
            return r.json()
        return {
            "ok": False,
            "conversation_id": payload.conversation_id or "",
            "reply": f"NOVA tam thoi gian doan (HTTP {r.status_code}). He thong WAF/SOC van hoat dong binh thuong.",
            "model": "unknown",
            "status": "degraded",
            "degraded": True,
            "error_code": f"HTTP_{r.status_code}",
            "tool_activities": [],
        }
    except requests.exceptions.Timeout:
        return {
            "ok": False,
            "conversation_id": payload.conversation_id or "",
            "reply": "NOVA phan hoi qua thoi gian cho (Timeout). Cac chuc nang WAF/SOC van hoat dong binh thuong.",
            "model": "unknown",
            "status": "degraded",
            "degraded": True,
            "error_code": "PROXY_TIMEOUT",
            "tool_activities": [],
        }
    except Exception:
        return {
            "ok": False,
            "conversation_id": payload.conversation_id or "",
            "reply": "Dich vu NOVA hien dang offline hoac khong the ket noi. Cac chuc nang WAF/SOC, Dashboard va Block/Unblock van hoat dong binh thuong.",
            "model": "unknown",
            "status": "offline",
            "degraded": True,
            "error_code": "NOVA_OFFLINE",
            "tool_activities": [],
        }


@router.get("/conversations")
async def nova_conversations(limit: int = 30, user: AuthUser = Depends(require_viewer)):
    try:
        r = await asyncio.to_thread(_safe_req, "GET", f"/conversations?limit={limit}", None, 3.0)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {"ok": False, "degraded": True, "count": 0, "conversations": []}


@router.get("/conversations/{conversation_id}")
async def nova_get_conversation(conversation_id: str, user: AuthUser = Depends(require_viewer)):
    try:
        r = await asyncio.to_thread(_safe_req, "GET", f"/conversations/{conversation_id}", None, 3.0)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {"ok": False, "degraded": True, "conversation": None}


@router.delete("/conversations/{conversation_id}")
async def nova_delete_conversation(conversation_id: str, user: AuthUser = Depends(require_viewer)):
    try:
        r = await asyncio.to_thread(_safe_req, "DELETE", f"/conversations/{conversation_id}", None, 3.0)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {"ok": False, "degraded": True}
'''

MAIN_PY = '''import asyncio
import logging
import os
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from app.api import incidents, investigations, responses, overview, detections, events, alerts, nova_proxy
from app.security.authentication import AuthUser
from app.security.authorization import require_operator, require_viewer
from app.services.detection_service import run_detection_cycle
from app.services.health_service import get_system_health, get_public_health
from app.services.response_service import cleanup_expired_blocks

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler("/opt/soc-platform/logs/soc-backend.log"),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger("soc-backend")

UI_HTML_PATH = "/opt/soc-platform/app/ui/console.html"
UI_STATIC_DIR = "/opt/soc-platform/app/ui/static"
os.makedirs(UI_STATIC_DIR, exist_ok=True)

_det_state = {
    "status": "starting",
    "interval_seconds": 10,
    "last_run_at": None,
    "last_triggered": 0,
    "failed_cycles": 0,
    "last_error": None,
}


async def _detection_loop():
    while True:
        try:
            res = await asyncio.to_thread(run_detection_cycle, 10)
            _det_state["status"] = "running"
            _det_state["last_run_at"] = datetime.now(timezone.utc).isoformat()
            _det_state["last_triggered"] = len(res) if isinstance(res, list) else 0
            _det_state["last_error"] = None
        except Exception as e:
            _det_state["status"] = "degraded"
            _det_state["failed_cycles"] = int(_det_state.get("failed_cycles", 0)) + 1
            _det_state["last_error"] = type(e).__name__
            logger.error(f"Detection loop error: {e}")
        await asyncio.sleep(10)


async def _ttl_cleanup_loop():
    while True:
        try:
            await asyncio.to_thread(cleanup_expired_blocks)
        except Exception as e:
            logger.error(f"TTL cleanup error: {e}")
        await asyncio.sleep(60)


@asynccontextmanager
async def lifespan(app: FastAPI):
    t1 = asyncio.create_task(_detection_loop())
    t2 = asyncio.create_task(_ttl_cleanup_loop())
    yield
    t1.cancel()
    t2.cancel()


app = FastAPI(title="ORBIT SIEM — WAF SOC Operations Platform", version="2.6.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=UI_STATIC_DIR), name="static")
app.include_router(incidents.router)
app.include_router(investigations.router)
app.include_router(responses.router)
app.include_router(overview.router)
app.include_router(detections.router)
app.include_router(events.router)
app.include_router(alerts.router)
app.include_router(nova_proxy.router)


@app.get("/", include_in_schema=False)
def root_redirect():
    return RedirectResponse(url="/ui")


@app.get("/api/health")
def health():
    return get_public_health(_det_state)


@app.get("/api/health/details")
def health_details(user: AuthUser = Depends(require_operator)):
    return get_system_health(_det_state)


@app.get("/api/auth/whoami")
def whoami(user: AuthUser = Depends(require_viewer)):
    return {"ok": True, "username": user.username, "role": user.role}


@app.get("/ui", response_class=HTMLResponse)
def soc_ui():
    with open(UI_HTML_PATH, "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())
'''

CONSOLE_HTML = r'''<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ORBIT SIEM — Security Operations Console</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%2338BDF8' stroke-width='2.2'%3E%3Ccircle cx='12' cy='12' r='4'/%3E%3Cellipse cx='12' cy='12' rx='10' ry='4.5' transform='rotate(-28 12 12)'/%3E%3C/svg%3E">
<script src="/static/chart.umd.min.js"></script>
<style>
  :root {
    color-scheme: dark;
    /* ORBIT SIEM Enterprise Design System Tokens */
    --bg-main: #0B1220;
    --bg-panel: #111B2B;
    --bg-elevated: #172437;
    --bg-hover: #1D2D44;
    --border: #26364A;
    --border-subtle: #1C293B;

    --primary: #38BDF8;
    --primary-strong: #0284C7;
    --accent: #2DD4BF;
    --secondary: #A78BFA;
    --muted: #94A3B8;

    --text-main: #F1F5F9;
    --text-sec: #CBD5E1;
    --text-muted: #94A3B8;
    --text-dim: #64748B;

    /* Security Severity & Semantic States */
    --sev-critical: #EF4444;
    --sev-high: #F97316;
    --sev-medium: #EAB308;
    --sev-low: #3B82F6;
    --sev-info: #64748B;
    --ok: #10B981;

    --radius-lg: 8px;
    --radius-md: 6px;
    --radius-sm: 4px;
    --sidebar-w: 236px;
    --drawer-w: 430px;
    --topbar-h: 50px;
  }

  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    inline-size: 100%;
    block-size: 100dvh;
    background: var(--bg-main);
    color: var(--text-main);
    font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 13px;
    line-height: 1.45;
    overflow: hidden;
    -webkit-font-smoothing: antialiased;
  }

  .num { font-variant-numeric: tabular-nums; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }

  /* App Shell */
  .app-shell {
    display: flex;
    inline-size: 100%;
    block-size: 100dvh;
    overflow: hidden;
  }

  /* Left Navigation Sidebar */
  .sidebar {
    inline-size: var(--sidebar-w);
    flex-shrink: 0;
    background: var(--bg-panel);
    border-inline-end: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    transition: inline-size 0.16s ease;
    z-index: 30;
  }
  .sidebar.collapsed { inline-size: 60px; }
  .sidebar.collapsed .brand-text,
  .sidebar.collapsed .nav-section-title,
  .sidebar.collapsed .nav-label,
  .sidebar.collapsed .sb-foot-label,
  .sidebar.collapsed .health-ratio { display: none; }
  .sidebar.collapsed .sb-header { justify-content: center; padding-inline: 8px; }
  .sidebar.collapsed .sb-item { justify-content: center; padding: 9px; }
  .sidebar.collapsed .health-trigger { justify-content: center; padding: 8px; }
  .sidebar.collapsed .sb-foot-row { flex-direction: column; }

  .sb-header {
    block-size: var(--topbar-h);
    padding-inline: 14px;
    border-block-end: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-shrink: 0;
  }
  .brand-lockup {
    display: inline-flex;
    align-items: center;
    gap: 9px;
    color: var(--text-main);
    font-weight: 700;
    font-size: 13.5px;
    letter-spacing: 0.4px;
    user-select: none;
    min-inline-size: 0;
  }
  .brand-mark {
    inline-size: 28px;
    block-size: 28px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--primary);
    display: grid;
    place-items: center;
    flex-shrink: 0;
    color: var(--primary);
  }
  .brand-text { display: flex; align-items: center; gap: 6px; white-space: nowrap; }
  .brand-tag {
    font-size: 9.5px;
    font-weight: 700;
    padding: 1px 5px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    color: var(--accent);
    border: 1px solid var(--border);
    letter-spacing: 0.5px;
  }

  .icon-btn {
    background: transparent;
    color: var(--text-muted);
    border: 1px solid transparent;
    inline-size: 28px;
    block-size: 28px;
    border-radius: var(--radius-md);
    cursor: pointer;
    display: inline-grid;
    place-items: center;
    flex-shrink: 0;
  }
  .icon-btn:hover { background: var(--bg-hover); color: var(--text-main); }

  .sb-nav {
    flex: 1;
    overflow-y: auto;
    overscroll-behavior: contain;
    scrollbar-gutter: stable;
    padding: 10px 8px;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .nav-section-title {
    font-size: 10px;
    font-weight: 700;
    color: var(--text-dim);
    text-transform: uppercase;
    letter-spacing: 0.8px;
    padding: 12px 10px 4px;
    user-select: none;
  }
  .nav-section-title:first-child { padding-block-start: 2px; }
  .sb-item {
    inline-size: 100%;
    background: transparent;
    color: var(--text-sec);
    border: 1px solid transparent;
    border-radius: var(--radius-md);
    padding: 8px 10px;
    cursor: pointer;
    font-size: 12.5px;
    font-weight: 500;
    display: flex;
    align-items: center;
    gap: 9px;
    text-align: left;
  }
  .sb-item svg { inline-size: 15px; block-size: 15px; flex-shrink: 0; color: var(--text-muted); }
  .sb-item:hover { background: var(--bg-hover); color: var(--text-main); }
  .sb-item:hover svg { color: var(--text-main); }
  .sb-item.active {
    background: var(--bg-elevated);
    color: var(--primary);
    border-color: var(--border);
    font-weight: 600;
  }
  .sb-item.active svg { color: var(--primary); }
  .nav-label { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

  .sb-footer {
    border-block-start: 1px solid var(--border);
    padding: 10px 8px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    flex-shrink: 0;
  }
  .health-trigger {
    inline-size: 100%;
    background: var(--bg-main);
    border: 1px solid var(--border);
    color: var(--text-sec);
    border-radius: var(--radius-md);
    padding: 7px 10px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    cursor: pointer;
    font-size: 12px;
    font-weight: 600;
  }
  .health-trigger:hover { background: var(--bg-hover); border-color: var(--primary); color: var(--text-main); }
  .health-trigger.active { background: var(--bg-elevated); border-color: var(--primary); color: var(--primary); }
  .health-left { display: inline-flex; align-items: center; gap: 7px; min-inline-size: 0; }
  .health-ratio { font-size: 11px; color: var(--text-muted); font-variant-numeric: tabular-nums; flex-shrink: 0; }
  .sb-foot-row { display: flex; gap: 6px; }
  .sb-foot-btn {
    flex: 1;
    background: transparent;
    border: 1px solid var(--border);
    color: var(--text-muted);
    border-radius: var(--radius-md);
    padding: 6px 8px;
    font-size: 11.5px;
    font-weight: 600;
    cursor: pointer;
    text-decoration: none;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
  }
  .sb-foot-btn:hover { background: var(--bg-hover); color: var(--text-main); border-color: var(--primary); }

  /* Center Workspace */
  .workspace {
    flex: 1;
    min-inline-size: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  /* Compact Single-Row Top Bar */
  .topbar {
    block-size: var(--topbar-h);
    background: var(--bg-panel);
    border-block-end: 1px solid var(--border);
    padding-inline: 18px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-shrink: 0;
  }
  .tb-left { display: flex; align-items: center; gap: 8px; min-inline-size: 0; }
  .tb-crumb {
    font-size: 11px;
    color: var(--text-dim);
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.6px;
    flex-shrink: 0;
  }
  .tb-sep { color: var(--border); flex-shrink: 0; }
  .tb-title {
    font-size: 14px;
    font-weight: 700;
    color: var(--text-main);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .tb-filter-pill {
    display: none;
    align-items: center;
    gap: 6px;
    padding: 2px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--primary);
    color: var(--primary);
    font-size: 11.5px;
    font-weight: 600;
    max-inline-size: 320px;
  }
  .tb-filter-pill.show { display: inline-flex; }
  .tb-filter-pill span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .tb-filter-pill button {
    background: none; border: none; color: var(--text-sec); cursor: pointer;
    padding: 0 2px; font-size: 13px; line-height: 1;
  }
  .tb-filter-pill button:hover { color: var(--text-main); }

  .tb-right { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }
  .ctrl-group { display: flex; align-items: center; gap: 7px; }
  .ctrl-group.hidden { display: none; }

  /* Segmented Time Range & Scale Controls */
  .seg-group {
    display: inline-flex;
    background: var(--bg-main);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    padding: 2px;
    gap: 2px;
  }
  .seg-btn {
    background: transparent;
    color: var(--text-muted);
    border: none;
    border-radius: var(--radius-sm);
    padding: 4px 9px;
    font-size: 11.5px;
    font-weight: 600;
    cursor: pointer;
  }
  .seg-btn:hover { color: var(--text-main); background: var(--bg-hover); }
  .seg-btn.active { background: var(--bg-elevated); color: var(--primary); }

  /* Restrained Contextual NOVA Button */
  .nova-toggle-btn {
    background: var(--bg-elevated);
    color: var(--text-sec);
    border: 1px solid var(--border);
    padding: 6px 11px;
    border-radius: var(--radius-md);
    cursor: pointer;
    font-size: 12px;
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    gap: 7px;
  }
  .nova-toggle-btn:hover { border-color: var(--primary); color: var(--text-main); }
  .nova-toggle-btn.active { background: var(--primary-strong); border-color: var(--primary); color: #fff; }

  .dot { inline-size: 7px; block-size: 7px; border-radius: 50%; flex-shrink: 0; background: var(--sev-info); }
  .dot.ok { background: var(--ok); }
  .dot.warn { background: var(--sev-medium); }
  .dot.err { background: var(--sev-critical); }

  /* Body Split */
  .body-split { flex: 1; min-block-size: 0; display: flex; overflow: hidden; position: relative; }
  .main { flex: 1; min-inline-size: 0; display: flex; flex-direction: column; overflow: hidden; }
  .view { display: none; flex: 1; min-block-size: 0; overflow: hidden; flex-direction: column; }
  .view.active { display: flex; }
  .dash-frame { display: block; flex: 1; inline-size: 100%; border: none; background: var(--bg-main); }

  .page-pad {
    padding: 16px 20px 24px;
    overflow-y: auto;
    overscroll-behavior: contain;
    scrollbar-gutter: stable;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  /* Buttons & Inputs */
  input, select {
    background: var(--bg-main);
    color: var(--text-main);
    border: 1px solid var(--border);
    padding: 6px 10px;
    border-radius: var(--radius-md);
    font-size: 12.5px;
    outline: none;
  }
  input:focus, select:focus { border-color: var(--primary); }

  .btn {
    background: var(--primary-strong);
    color: #fff;
    border: 1px solid transparent;
    padding: 6px 12px;
    border-radius: var(--radius-md);
    cursor: pointer;
    font-size: 12px;
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    text-decoration: none;
    white-space: nowrap;
  }
  .btn:hover { background: #0369A1; }
  .btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .btn.sm { padding: 4px 8px; font-size: 11px; }
  .btn.danger { background: #B91C1C; border-color: #DC2626; }
  .btn.danger:hover { background: #991B1B; }
  .btn.success { background: #047857; border-color: #059669; }
  .btn.success:hover { background: #065F46; }
  .btn.warn { background: #92400E; color: #FEF3C7; border-color: #B45309; }
  .btn.warn:hover { background: #78350F; }
  .btn.ai { background: var(--bg-elevated); border-color: var(--border); color: var(--primary); }
  .btn.ai:hover { border-color: var(--primary); color: var(--text-main); }
  .btn.ghost { background: var(--bg-elevated); border-color: var(--border); color: var(--text-sec); }
  .btn.ghost:hover { background: var(--bg-hover); color: var(--text-main); border-color: var(--primary); }

  /* Panels / Cards */
  .panel {
    background: var(--bg-panel);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    padding: 14px 16px;
    min-inline-size: 0;
  }
  .panel-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    flex-wrap: wrap;
    gap: 8px;
    margin-block-end: 12px;
  }
  .panel-title-wrap { min-inline-size: 0; }
  .panel-title {
    margin: 0;
    font-size: 13.5px;
    font-weight: 700;
    color: var(--text-main);
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .panel-sub {
    margin-block-start: 2px;
    font-size: 11.5px;
    color: var(--text-muted);
  }
  .panel-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }

  /* Inline Status / Auth / Error Banners */
  .state-banner {
    display: none;
    background: var(--bg-panel);
    border: 1px solid var(--border);
    border-inline-start: 3px solid var(--primary);
    border-radius: var(--radius-lg);
    padding: 14px 16px;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }
  .state-banner.show { display: flex; }
  .state-banner.warn { border-inline-start-color: var(--sev-medium); }
  .state-banner.err { border-inline-start-color: var(--sev-critical); }
  .state-banner-title { font-size: 13px; font-weight: 700; color: var(--text-main); }
  .state-banner-sub { font-size: 12px; color: var(--text-muted); margin-block-start: 2px; }

  /* Overview Metadata Strip */
  .ov-meta-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px 16px;
    padding: 8px 12px;
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    font-size: 11.5px;
    color: var(--text-muted);
  }
  .ov-meta-items { display: flex; align-items: center; flex-wrap: wrap; gap: 14px; }
  .ov-meta-items strong { color: var(--text-sec); font-weight: 600; }

  /* 6 KPI Cards — Balanced 2-Group Enterprise Grid (Subgrid Aligned) */
  .ov-kpi-groups {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 14px;
  }
  .kpi-group-box {
    background: var(--bg-panel);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    padding: 12px 14px 14px;
    min-inline-size: 0;
  }
  .kpi-group-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-block-end: 10px;
    padding-block-end: 7px;
    border-block-end: 1px solid var(--border-subtle);
  }
  .kpi-group-tag {
    font-size: 10.5px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.7px;
    color: var(--primary);
  }
  .kpi-group-box.ops .kpi-group-tag { color: var(--accent); }
  .kpi-group-note { font-size: 11px; color: var(--text-dim); }

  .kpi-grid-3 {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 10px;
    align-items: stretch;
  }
  .kpi-card {
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    padding: 11px 12px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 6px;
    min-inline-size: 0;
    min-block-size: 104px;
  }
  .kpi-card-top {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 6px;
  }
  .kpi-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-sec);
    line-height: 1.3;
    word-break: break-word;
  }
  .kpi-info-btn {
    flex-shrink: 0;
    inline-size: 17px;
    block-size: 17px;
    border-radius: 50%;
    border: 1px solid var(--border);
    background: var(--bg-main);
    color: var(--text-muted);
    font-size: 10px;
    font-weight: 700;
    cursor: pointer;
    display: inline-grid;
    place-items: center;
    padding: 0;
  }
  .kpi-info-btn:hover, .kpi-info-btn:focus-visible {
    border-color: var(--primary);
    color: var(--primary);
    outline: none;
  }
  .kpi-num-row {
    display: flex;
    align-items: baseline;
    gap: 6px;
    flex-wrap: wrap;
  }
  .kpi-value {
    font-size: 26px;
    font-weight: 700;
    line-height: 1.1;
    color: var(--text-main);
    font-variant-numeric: tabular-nums;
  }
  .kpi-unit {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-muted);
  }
  .kpi-sub {
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.35;
    display: flex;
    flex-wrap: wrap;
    gap: 4px 8px;
  }
  .kpi-sub .c-blk { color: var(--sev-critical); font-weight: 600; }
  .kpi-sub .c-alr { color: var(--sev-medium); font-weight: 600; }
  .kpi-sub .c-high { color: var(--sev-high); font-weight: 600; }
  .kpi-sub .c-ok { color: var(--accent); font-weight: 600; }
  .kpi-sub .c-pri { color: var(--primary); font-weight: 600; }

  /* Accessible Toggletip Popovers for KPI Definitions */
  .kpi-tip[popover] {
    max-inline-size: 310px;
    background: var(--bg-elevated);
    color: var(--text-sec);
    border: 1px solid var(--primary);
    border-radius: var(--radius-md);
    padding: 10px 12px;
    font-size: 12px;
    line-height: 1.45;
    box-shadow: 0 12px 30px rgba(0, 0, 0, 0.55);
  }
  .kpi-tip-title { font-weight: 700; color: var(--text-main); margin-block-end: 4px; font-size: 12px; }
  .kpi-tip-src { margin-block-start: 6px; font-size: 10.5px; color: var(--text-muted); font-family: monospace; }
  @supports (position-area: block-end) {
    .kpi-tip[popover] {
      inset: auto;
      margin: 6px 0 0 0;
      position-area: block-end span-inline-end;
      position-try-fallbacks: flip-block, flip-inline, flip-block flip-inline;
    }
  }

  /* Overview Charts & Tables Grid */
  .ov-row-2 {
    display: grid;
    grid-template-columns: minmax(0, 8fr) minmax(0, 4fr);
    gap: 14px;
  }
  .ov-row-3 {
    display: grid;
    grid-template-columns: minmax(0, 6fr) minmax(0, 6fr);
    gap: 14px;
  }
  .ov-row-4 {
    display: grid;
    grid-template-columns: minmax(0, 7fr) minmax(0, 5fr);
    gap: 14px;
  }

  .chart-box {
    position: relative;
    inline-size: 100%;
    block-size: 248px;
  }
  .chart-box.sm { block-size: 196px; }
  .chart-box.xs { block-size: 112px; }
  .chart-box canvas { display: block; inline-size: 100%; block-size: 100%; }
  .chart-empty {
    position: absolute;
    inset: 0;
    display: none;
    place-items: center;
    text-align: center;
    padding: 16px;
    color: var(--text-muted);
    font-size: 12px;
    background: rgba(11, 18, 32, 0.65);
    border-radius: var(--radius-md);
  }
  .chart-empty.show { display: grid; }

  /* Action Distribution Split Layout */
  .action-dist-wrap {
    display: grid;
    grid-template-columns: 155px minmax(0, 1fr);
    gap: 14px;
    align-items: center;
  }
  .doughnut-wrap {
    position: relative;
    inline-size: 155px;
    block-size: 155px;
    margin-inline: auto;
  }
  .doughnut-center {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    pointer-events: none;
  }
  .doughnut-center .dc-val { font-size: 20px; font-weight: 700; color: var(--text-main); font-variant-numeric: tabular-nums; }
  .doughnut-center .dc-lbl { font-size: 10px; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.5px; }

  .stat-list { display: flex; flex-direction: column; gap: 8px; }
  .stat-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 7px 9px;
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    font-size: 12px;
  }
  .stat-row-l { display: flex; align-items: center; gap: 7px; font-weight: 600; color: var(--text-sec); }
  .stat-swatch { inline-size: 9px; block-size: 9px; border-radius: 2px; flex-shrink: 0; }
  .stat-row-r { display: flex; align-items: baseline; gap: 8px; font-variant-numeric: tabular-nums; }
  .stat-cnt { font-weight: 700; color: var(--text-main); }
  .stat-pct { font-size: 11px; color: var(--text-muted); min-inline-size: 46px; text-align: right; }

  .footnote-box {
    margin-block-start: 10px;
    padding: 7px 10px;
    background: var(--bg-main);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.4;
  }

  /* CRS Breakdown List */
  .crs-list {
    margin-block-start: 10px;
    display: flex;
    flex-direction: column;
    gap: 5px;
    max-block-size: 165px;
    overflow-y: auto;
  }
  .crs-item {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto auto;
    align-items: center;
    gap: 8px;
    padding: 5px 8px;
    background: var(--bg-elevated);
    border-radius: var(--radius-sm);
    font-size: 11.5px;
  }
  .crs-name { color: var(--text-sec); font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .crs-group-pill {
    font-size: 10px;
    padding: 1px 6px;
    border-radius: var(--radius-sm);
    background: var(--bg-main);
    border: 1px solid var(--border);
    color: var(--text-muted);
    white-space: nowrap;
  }
  .crs-group-pill.exploit { color: var(--sev-high); border-color: rgba(249, 115, 22, 0.35); }
  .crs-group-pill.blocklist { color: var(--sev-critical); border-color: rgba(239, 68, 68, 0.35); }
  .crs-group-pill.recon { color: var(--sev-medium); border-color: rgba(234, 179, 8, 0.35); }
  .crs-metrics { font-variant-numeric: tabular-nums; font-weight: 600; color: var(--text-main); white-space: nowrap; }
  .crs-metrics span { color: var(--text-muted); font-weight: 400; margin-inline-start: 4px; }

  /* Responsive Semantic Tables (Modern Web Guidance) */
  .table-wrapper {
    overflow: auto;
    max-inline-size: 100%;
    max-block-size: 420px;
    container-type: inline-size;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    scrollbar-gutter: stable;
  }
  .table-wrapper.compact { max-block-size: 245px; }
  .table-wrapper.compact th,
  .table-wrapper.compact td { padding: 7px 8px; }
  table {
    inline-size: 100%;
    border-collapse: separate;
    border-spacing: 0;
    font-size: 12px;
  }
  thead {
    position: sticky;
    inset-block-start: 0;
    z-index: 2;
  }
  th, td {
    padding: 8px 10px;
    border-block-end: 1px solid var(--border-subtle);
    text-align: left;
    vertical-align: middle;
  }
  th {
    background: var(--bg-main);
    color: var(--text-muted);
    font-weight: 600;
    font-size: 10.5px;
    text-transform: uppercase;
    letter-spacing: 0.45px;
    white-space: nowrap;
  }
  tbody tr:last-child td { border-block-end: none; }
  tbody tr:hover td { background: var(--bg-hover); }
  .td-num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
  th.th-num { text-align: right; }

  .drill-link {
    color: var(--primary);
    text-decoration: none;
    font-weight: 600;
    cursor: pointer;
    background: none;
    border: none;
    padding: 0;
    font: inherit;
    text-align: left;
  }
  .drill-link:hover { text-decoration: underline; color: #7DD3FC; }

  /* Badges — Strictly Semantic, Restrained */
  .badge {
    padding: 2px 6px;
    border-radius: var(--radius-sm);
    font-size: 10px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.35px;
    display: inline-block;
    white-space: nowrap;
  }
  .badge.critical, .badge.CRITICAL, .badge.BLOCK, .badge.DOWN {
    background: rgba(239, 68, 68, 0.16);
    color: #FCA5A5;
    border: 1px solid rgba(239, 68, 68, 0.4);
  }
  .badge.high, .badge.HIGH {
    background: rgba(249, 115, 22, 0.16);
    color: #FDBA74;
    border: 1px solid rgba(249, 115, 22, 0.4);
  }
  .badge.medium, .badge.MEDIUM, .badge.ALERT, .badge.STALE, .badge.DEGRADED {
    background: rgba(234, 179, 8, 0.16);
    color: #FDE047;
    border: 1px solid rgba(234, 179, 8, 0.38);
  }
  .badge.low, .badge.LOW {
    background: rgba(59, 130, 246, 0.16);
    color: #93C5FD;
    border: 1px solid rgba(59, 130, 246, 0.4);
  }
  .badge.ALLOW, .badge.HEALTHY, .badge.VERIFIED, .badge.ACTIVE {
    background: rgba(16, 185, 129, 0.15);
    color: #6EE7B7;
    border: 1px solid rgba(16, 185, 129, 0.38);
  }
  .badge.INFO, .badge.info, .badge.fp, .badge.closed, .badge.neutral {
    background: rgba(100, 116, 139, 0.18);
    color: var(--text-sec);
    border: 1px solid rgba(100, 116, 139, 0.4);
  }
  .badge.PERM {
    background: rgba(239, 68, 68, 0.22);
    color: #FECACA;
    border: 1px solid rgba(239, 68, 68, 0.55);
  }

  /* Incident Status Pills Summary */
  .inc-status-strip {
    display: grid;
    grid-template-columns: repeat(6, minmax(0, 1fr));
    gap: 6px;
    margin-block-end: 10px;
  }
  .inc-st-cell {
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 6px 8px;
    text-align: center;
  }
  .inc-st-val { font-size: 16px; font-weight: 700; font-variant-numeric: tabular-nums; color: var(--text-main); }
  .inc-st-lbl { font-size: 9.5px; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.3px; margin-block-start: 2px; }

  /* Dedicated System Health Page */
  .health-hero {
    background: var(--bg-panel);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    padding: 16px 18px;
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    flex-wrap: wrap;
  }
  .health-hero-left { display: flex; flex-direction: column; gap: 6px; min-inline-size: 0; }
  .health-hero-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .health-hero-title { font-size: 16px; font-weight: 700; color: var(--text-main); margin: 0; }
  .health-reasons {
    margin: 4px 0 0;
    padding-inline-start: 18px;
    color: var(--text-sec);
    font-size: 12px;
  }
  .health-reasons li { margin-block: 2px; }

  .health-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 14px;
  }
  .health-card {
    background: var(--bg-panel);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-inline-size: 0;
  }
  .health-card.span-2 { grid-column: span 2; }
  .hc-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding-block-end: 8px;
    border-block-end: 1px solid var(--border-subtle);
  }
  .hc-title { font-size: 13.5px; font-weight: 700; color: var(--text-main); }
  .hc-sub { font-size: 11px; color: var(--text-muted); margin-block-start: 2px; }

  .kv-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px 12px;
  }
  .kv-grid.cols-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .kv-item {
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 8px 10px;
    min-inline-size: 0;
  }
  .kv-k { font-size: 10.5px; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.4px; }
  .kv-v {
    font-size: 13px;
    font-weight: 700;
    color: var(--text-main);
    margin-block-start: 3px;
    font-variant-numeric: tabular-nums;
    word-break: break-word;
  }

  /* Operations & Response Specifics */
  .ops-kpi-row {
    display: grid;
    grid-template-columns: minmax(0, 3fr) minmax(0, 1fr);
    gap: 14px;
  }
  .queue-tabs {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-block-end: 12px;
    border-block-end: 1px solid var(--border);
    padding-block-end: 10px;
  }
  .q-tab {
    background: transparent;
    color: var(--text-muted);
    border: 1px solid transparent;
    padding: 5px 10px;
    border-radius: var(--radius-md);
    cursor: pointer;
    font-size: 12px;
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .q-tab:hover { background: var(--bg-hover); color: var(--text-main); }
  .q-tab.active { background: var(--bg-elevated); color: var(--primary); border-color: var(--border); }
  .q-cnt {
    font-size: 10.5px;
    padding: 1px 6px;
    border-radius: 999px;
    background: var(--bg-main);
    color: var(--text-sec);
    font-variant-numeric: tabular-nums;
  }
  .q-tab.active .q-cnt { color: var(--primary); }

  .fp-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-block-end: 10px; }
  .fp-chip {
    background: var(--bg-main);
    color: var(--text-sec);
    border: 1px solid var(--border);
    padding: 5px 9px;
    border-radius: var(--radius-sm);
    font-size: 11.5px;
    cursor: pointer;
  }
  .fp-chip:hover { border-color: var(--primary); color: var(--text-main); }

  /* IP Investigation Summary Grid */
  .inv-summary-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 10px;
    margin-block-end: 10px;
  }

  /* Contextual NOVA Side Drawer */
  .nova-drawer {
    inline-size: 0;
    overflow: hidden;
    flex-shrink: 0;
    background: var(--bg-panel);
    border-inline-start: 0 solid var(--border);
    display: flex;
    flex-direction: column;
    transition: inline-size 0.18s ease;
  }
  .nova-drawer.open { inline-size: var(--drawer-w); border-inline-start-width: 1px; }
  .nova-drawer.open.wide { inline-size: 600px; }
  .nova-head {
    padding: 10px 14px;
    background: var(--bg-elevated);
    border-block-end: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-shrink: 0;
  }
  .nova-head-title { display: flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 700; color: var(--text-main); }
  .nova-ctx-bar {
    display: none;
    padding: 7px 14px;
    background: var(--bg-main);
    border-block-end: 1px solid var(--border);
    font-size: 11.5px;
    color: var(--primary);
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-shrink: 0;
  }
  .nova-ctx-bar.show { display: flex; }
  .nova-warn {
    background: rgba(234, 179, 8, 0.1);
    border-block-end: 1px solid rgba(234, 179, 8, 0.35);
    color: #FDE047;
    padding: 8px 14px;
    font-size: 11.5px;
    display: none;
    flex-shrink: 0;
  }
  .nova-history-panel {
    display: none;
    max-block-size: 200px;
    overflow-y: auto;
    padding: 8px 10px;
    background: var(--bg-main);
    border-block-end: 1px solid var(--border);
    flex-shrink: 0;
  }
  .nova-history-panel.open { display: block; }
  .conv-item {
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    cursor: pointer;
    font-size: 12px;
    color: var(--text-sec);
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 6px;
  }
  .conv-item:hover { background: var(--bg-hover); }
  .conv-item.active { background: var(--bg-elevated); color: var(--primary); }

  .chat-messages {
    flex: 1;
    overflow-y: auto;
    overscroll-behavior: contain;
    padding: 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    background: var(--bg-main);
  }
  .msg {
    max-inline-size: 94%;
    padding: 10px 12px;
    border-radius: var(--radius-lg);
    font-size: 12.5px;
    line-height: 1.55;
    word-wrap: break-word;
  }
  .msg.user { align-self: flex-end; background: var(--primary-strong); color: #fff; }
  .msg.assistant { align-self: flex-start; background: var(--bg-elevated); border: 1px solid var(--border); color: var(--text-sec); }
  .msg.degraded { border-color: var(--sev-medium); background: #231E12; color: #FDE047; }
  .tool-chips { display: flex; flex-wrap: wrap; gap: 5px; margin-block-end: 7px; }
  .tool-chip {
    font-size: 10.5px;
    padding: 2px 6px;
    border-radius: var(--radius-sm);
    background: var(--bg-main);
    border: 1px solid var(--border);
    color: var(--primary);
    font-family: monospace;
  }
  .msg table { margin: 7px 0; font-size: 11.5px; border: 1px solid var(--border); display: block; overflow-x: auto; }
  .msg th, .msg td { padding: 5px 7px; border: 1px solid var(--border); }
  .msg code { background: var(--bg-main); padding: 1px 4px; border-radius: 3px; font-family: monospace; font-size: 11.5px; color: var(--primary); }

  .quick-prompts {
    padding: 8px 12px;
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    border-block-start: 1px solid var(--border);
    background: var(--bg-panel);
    flex-shrink: 0;
  }
  .qp-btn {
    background: var(--bg-elevated);
    color: var(--text-sec);
    border: 1px solid var(--border);
    padding: 4px 9px;
    border-radius: var(--radius-sm);
    font-size: 11px;
    cursor: pointer;
    font-weight: 500;
  }
  .qp-btn:hover { border-color: var(--primary); color: var(--text-main); }
  .chat-input-bar {
    padding: 10px 12px;
    background: var(--bg-elevated);
    border-block-start: 1px solid var(--border);
    display: flex;
    gap: 8px;
    flex-shrink: 0;
  }
  .chat-input-bar input { flex: 1; padding: 7px 10px; font-size: 12.5px; }
  .nova-foot-note {
    padding: 5px 12px;
    background: var(--bg-main);
    border-block-start: 1px solid var(--border-subtle);
    font-size: 10.5px;
    color: var(--text-dim);
    text-align: center;
    flex-shrink: 0;
  }

  /* Native Modal <dialog> */
  dialog.soc-dialog {
    background: var(--bg-panel);
    color: var(--text-main);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    padding: 20px;
    inline-size: min(92vw, 560px);
    max-block-size: 84dvh;
    overflow-y: auto;
    box-shadow: 0 20px 50px rgba(0, 0, 0, 0.72);
  }
  dialog.soc-dialog.wide { inline-size: min(92vw, 760px); }
  dialog.soc-dialog.danger { border-block-start: 3px solid var(--sev-critical); }
  dialog.soc-dialog:modal { overscroll-behavior: contain; }
  dialog.soc-dialog::backdrop { background: rgba(6, 10, 18, 0.76); }
  dialog.soc-dialog h1 { margin: 0 0 12px; font-size: 15.5px; color: var(--primary); }
  dialog.soc-dialog.danger h1 { color: #FCA5A5; }

  .modal-meta {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 10px;
    background: var(--bg-main);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    padding: 11px 13px;
    margin-block-end: 14px;
    font-size: 12px;
  }
  .meta-k { color: var(--text-muted); font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.4px; }
  .meta-v { color: var(--text-main); font-weight: 700; margin-block-start: 2px; font-family: monospace; font-size: 12.5px; }
  .field-label { display: block; font-size: 12px; font-weight: 600; color: var(--text-sec); margin-block-end: 7px; }
  .ttl-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 7px; margin-block-end: 10px; }
  .ttl-opt {
    background: var(--bg-main);
    color: var(--text-sec);
    border: 1px solid var(--border);
    padding: 8px 4px;
    border-radius: var(--radius-md);
    cursor: pointer;
    font-size: 11.5px;
    font-weight: 600;
    text-align: center;
  }
  .ttl-opt:hover { border-color: var(--primary); color: var(--text-main); }
  .ttl-opt.selected { background: var(--primary-strong); border-color: var(--primary); color: #fff; }
  .ttl-opt.perm.selected { background: #B91C1C; border-color: var(--sev-critical); color: #fff; }
  .perm-note {
    display: none;
    font-size: 11.5px;
    color: #FCA5A5;
    background: rgba(239, 68, 68, 0.12);
    border: 1px solid rgba(239, 68, 68, 0.35);
    border-radius: var(--radius-md);
    padding: 8px 10px;
    margin-block-end: 12px;
  }
  .dialog-actions { display: flex; justify-content: flex-end; gap: 8px; margin-block-start: 14px; }

  .toast {
    position: fixed;
    inset-block-end: 18px;
    inset-inline-end: 20px;
    z-index: 300;
    background: var(--bg-elevated);
    color: var(--text-main);
    border: 1px solid var(--border);
    border-inline-start: 4px solid var(--primary);
    border-radius: var(--radius-md);
    padding: 10px 14px;
    font-size: 12.5px;
    box-shadow: 0 10px 28px rgba(0, 0, 0, 0.55);
    display: none;
    max-inline-size: 420px;
  }
  .toast.ok { border-inline-start-color: var(--ok); }
  .toast.err { border-inline-start-color: var(--sev-critical); }

  /* Event Explorer — Native Log Investigation & Detail Inspector */
  .ev-filter-row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  .ev-filter-row + .ev-filter-row { margin-block-start: 8px; }
  .ev-search-input { flex: 1 1 280px; min-inline-size: 200px; }
  .ev-field-input { flex: 1 1 140px; min-inline-size: 120px; }
  .ev-chips-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    margin-block-start: 10px;
    padding-block-start: 10px;
    border-block-start: 1px solid var(--border-subtle);
  }
  .ev-chip-list { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
  .ev-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 2px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--primary);
    color: var(--primary);
    font-size: 11px;
    font-weight: 600;
  }
  .ev-chip button {
    background: none; border: none; color: var(--text-sec); cursor: pointer;
    padding: 0 2px; font-size: 13px; line-height: 1;
  }
  .ev-chip button:hover { color: var(--text-main); }
  .ev-facet-pills { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
  .ev-facet-btn {
    background: var(--bg-main);
    border: 1px solid var(--border);
    color: var(--text-sec);
    border-radius: var(--radius-sm);
    padding: 3px 8px;
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    font-variant-numeric: tabular-nums;
  }
  .ev-facet-btn:hover { border-color: var(--primary); color: var(--text-main); }
  .ev-facet-btn.active { background: var(--bg-elevated); border-color: var(--primary); color: var(--primary); }

  .ev-split {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 14px;
    align-items: start;
  }
  .ev-split.detail-open {
    grid-template-columns: minmax(0, 1.35fr) minmax(400px, 1fr);
  }
  .ev-table-wrap { max-block-size: 560px; }
  tbody tr.ev-row { cursor: pointer; }
  tbody tr.ev-row.selected td { background: rgba(56, 189, 248, 0.12); }
  .ev-url-cell {
    max-inline-size: 240px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .corr-pill {
    display: inline-block;
    padding: 1px 6px;
    margin: 1px 3px 1px 0;
    border-radius: var(--radius-sm);
    font-size: 10px;
    font-weight: 700;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    cursor: pointer;
    border: 1px solid var(--border);
    background: var(--bg-main);
    color: var(--primary);
  }
  .corr-pill:hover { border-color: var(--primary); background: var(--bg-hover); }
  .corr-pill.alr { color: #FDBA74; border-color: rgba(249, 115, 22, 0.45); }
  .corr-pill.inc { color: #FCA5A5; border-color: rgba(239, 68, 68, 0.45); }

  .ev-pagination {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
    margin-block-start: 10px;
    padding-block-start: 10px;
    border-block-start: 1px solid var(--border-subtle);
    font-size: 12px;
    color: var(--text-muted);
  }
  .ev-pag-controls { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }

  /* Event Detail Inspector & Accessible Tabs (Modern Web Guidance) */
  .ev-detail-pane {
    display: none;
    background: var(--bg-panel);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    overflow: hidden;
    min-inline-size: 0;
  }
  .ev-split.detail-open .ev-detail-pane { display: flex; flex-direction: column; }
  .ev-detail-head {
    padding: 12px 14px;
    background: var(--bg-elevated);
    border-block-end: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 10px;
  }
  .ev-detail-meta {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    align-items: center;
    margin-block-start: 6px;
  }
  .ev-tablist {
    display: flex;
    overflow-x: auto;
    border-block-end: 1px solid var(--border);
    background: var(--bg-panel);
    padding-inline: 10px;
    gap: 4px;
    flex-shrink: 0;
  }
  .ev-tablist [role="tab"] {
    position: relative;
    flex: none;
    background: transparent;
    border: none;
    color: var(--text-muted);
    padding: 9px 11px;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
  }
  .ev-tablist [role="tab"]:hover { color: var(--text-main); }
  .ev-tablist [role="tab"][aria-selected="true"] { color: var(--primary); }
  .ev-tablist [role="tab"][aria-selected="true"]::after {
    content: "";
    position: absolute;
    inset: auto 0 0;
    border-block-end: 2px solid var(--primary);
  }
  .ev-tab-panels {
    display: grid;
    min-inline-size: 0;
  }
  .ev-tab-panels > [role="tabpanel"] {
    grid-area: 1 / 1;
    min-inline-size: 0;
  }
  .ev-tab-inner {
    padding: 12px 14px;
    max-block-size: 510px;
    overflow-y: auto;
    overscroll-behavior: contain;
    scrollbar-gutter: stable;
  }
  .ecs-group { margin-block-end: 12px; }
  .ecs-group:last-child { margin-block-end: 0; }
  .ecs-group-title {
    font-size: 10.5px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.6px;
    color: var(--accent);
    margin-block-end: 6px;
  }
  .ecs-kv-table {
    inline-size: 100%;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    overflow: hidden;
  }
  .ecs-kv-table td { padding: 5px 8px; font-size: 11.5px; vertical-align: top; }
  .ecs-kv-table td.ecs-k {
    inline-size: 38%;
    color: var(--text-muted);
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    background: var(--bg-main);
    word-break: break-word;
  }
  .ecs-kv-table td.ecs-v {
    color: var(--text-main);
    word-break: break-word;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
  .code-toolbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    margin-block-end: 8px;
  }
  .code-surface {
    margin: 0;
    padding: 10px 12px;
    background: #080E1A;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 11.5px;
    line-height: 1.5;
    color: var(--text-sec);
    overflow: auto;
    max-block-size: 420px;
    white-space: pre;
  }
  .code-surface.wrap { white-space: pre-wrap; word-break: break-word; }
  .jk { color: #7DD3FC; }
  .js { color: #86EFAC; }
  .jn { color: #FDBA74; }
  .jb { color: #C4B5FD; }
  .jnull { color: #94A3B8; }
  .corr-card {
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 9px 11px;
    margin-block-end: 8px;
  }
  .corr-card-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    margin-block-end: 4px;
  }

  /* Alert Management Triage Form & Clickable KPI Affordance */
  .kpi-card.clickable { cursor: pointer; }
  .kpi-card.clickable:hover { border-color: var(--primary); }
  .triage-form {
    background: var(--bg-main);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    padding: 11px 12px;
    margin-block: 10px;
  }
  .triage-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
    margin-block-end: 8px;
  }
  .triage-field label {
    display: block;
    font-size: 10.5px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.4px;
    color: var(--text-muted);
    margin-block-end: 4px;
  }
  .triage-field input,
  .triage-field select,
  .triage-field textarea {
    inline-size: 100%;
    background: var(--bg-panel);
    color: var(--text-main);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 6px 8px;
    font-size: 12px;
    font-family: inherit;
    outline: none;
  }
  .triage-field input:focus,
  .triage-field select:focus,
  .triage-field textarea:focus { border-color: var(--primary); }
  .ack-tag {
    font-size: 10px;
    font-weight: 700;
    color: var(--ok);
    margin-inline-start: 4px;
  }
  .mitre-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 2px 7px;
    border-radius: var(--radius-sm);
    background: var(--bg-main);
    border: 1px solid rgba(167, 139, 250, 0.42);
    color: #C4B5FD;
    font-size: 10.5px;
    font-weight: 600;
  }
  button.mitre-pill.clickable {
    cursor: pointer;
    font-family: inherit;
  }
  button.mitre-pill.clickable:hover {
    border-color: var(--primary);
    color: var(--primary);
    background: var(--bg-elevated);
  }

  /* Detection Engineering Styles */
  .det-kpi-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 10px;
  }
  .det-kpi-grid .kpi-card { min-block-size: 86px; }
  .role-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 9px;
    border-radius: var(--radius-sm);
    font-size: 11px;
    font-weight: 700;
    border: 1px solid var(--border);
    background: var(--bg-elevated);
    color: var(--text-sec);
    white-space: nowrap;
  }
  .role-pill.operator {
    border-color: rgba(45, 212, 191, 0.45);
    color: var(--accent);
    background: rgba(45, 212, 191, 0.08);
  }
  .role-pill.viewer {
    border-color: rgba(234, 179, 8, 0.45);
    color: #FDE047;
    background: rgba(234, 179, 8, 0.08);
  }
  .det-logic-box {
    background: var(--bg-main);
    border: 1px solid var(--border);
    border-inline-start: 3px solid var(--primary);
    border-radius: var(--radius-md);
    padding: 11px 13px;
    font-size: 12px;
    line-height: 1.55;
    color: var(--text-sec);
    margin-block-end: 10px;
  }
  .det-fp-box {
    background: var(--bg-main);
    border: 1px solid var(--border);
    border-inline-start: 3px solid var(--sev-medium);
    border-radius: var(--radius-md);
    padding: 11px 13px;
    font-size: 12px;
    line-height: 1.55;
    color: var(--text-sec);
    margin-block-end: 10px;
  }
  .dryrun-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    padding: 9px 12px;
    border-radius: var(--radius-md);
    background: rgba(16, 185, 129, 0.09);
    border: 1px solid rgba(16, 185, 129, 0.35);
    color: #A7F3D0;
    font-size: 11.5px;
    margin-block-end: 10px;
  }
  .dryrun-metrics {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px;
    margin-block-end: 10px;
  }
  .triage-field input:user-invalid,
  .triage-field textarea:user-invalid {
    border-color: var(--sev-critical);
    background: rgba(239, 68, 68, 0.08);
  }
  .field-err-msg {
    display: none;
    color: #FCA5A5;
    font-size: 10.5px;
    margin-block-start: 3px;
  }
  .triage-field input:user-invalid + .field-err-msg,
  .triage-field textarea:user-invalid + .field-err-msg {
    display: block;
  }
  .det-switch-wrap {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    cursor: pointer;
    user-select: none;
    font-size: 11.5px;
    color: var(--text-sec);
  }
  .det-switch-wrap.disabled { opacity: 0.55; cursor: not-allowed; }
  input[type="checkbox"][switch] {
    accent-color: var(--accent);
    margin: 0;
    cursor: pointer;
  }
  input[type="checkbox"][switch]:focus-visible {
    outline: 2px solid var(--primary);
    outline-offset: 2px;
  }
  html.no-native-switch input[type="checkbox"][switch] {
    appearance: none;
    -webkit-appearance: none;
    inline-size: 32px;
    block-size: 18px;
    border-radius: 999px;
    background: var(--bg-main);
    border: 1px solid var(--border);
    position: relative;
    transition: background 0.14s ease, border-color 0.14s ease;
    flex-shrink: 0;
  }
  html.no-native-switch input[type="checkbox"][switch]::after {
    content: "";
    position: absolute;
    inset-block-start: 2px;
    inset-inline-start: 2px;
    inline-size: 12px;
    block-size: 12px;
    border-radius: 50%;
    background: var(--text-muted);
    transition: transform 0.14s ease, background 0.14s ease;
  }
  html.no-native-switch input[type="checkbox"][switch]:checked {
    background: rgba(45, 212, 191, 0.24);
    border-color: var(--accent);
  }
  html.no-native-switch input[type="checkbox"][switch]:checked::after {
    transform: translateX(14px);
    background: var(--accent);
  }
  html.no-native-switch input[type="checkbox"][switch]:disabled {
    cursor: not-allowed;
    opacity: 0.6;
  }
  .det-sub-grid {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-inline-size: 0;
  }

  /* Responsive Breakpoints */
  @media (max-width: 1320px) {
    .ov-kpi-groups { grid-template-columns: 1fr; }
    .ov-row-2, .ov-row-3, .ov-row-4 { grid-template-columns: 1fr; }
    .ev-split.detail-open { grid-template-columns: 1fr; }
  }
  @media (max-width: 1100px) {
    .ops-kpi-row, .health-grid { grid-template-columns: 1fr; }
    .det-kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .health-card.span-2 { grid-column: auto; }
    .inv-summary-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .nova-drawer.open {
      position: absolute;
      inset-block: 0;
      inset-inline-end: 0;
      z-index: 40;
      box-shadow: -12px 0 32px rgba(0, 0, 0, 0.65);
    }
  }
  @media (max-width: 820px) {
    .kpi-grid-3 { grid-template-columns: 1fr; }
    .action-dist-wrap { grid-template-columns: 1fr; }
    .inc-status-strip { grid-template-columns: repeat(3, minmax(0, 1fr)); }
    .kv-grid.cols-3 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
</style>
</head>
<body>

<div class="app-shell">
  <!-- LEFT SIDEBAR NAVIGATION -->
  <aside class="sidebar" id="sidebar" aria-label="ORBIT SIEM Navigation">
    <div class="sb-header">
      <div class="brand-lockup">
        <div class="brand-mark" aria-hidden="true">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
            <circle cx="12" cy="12" r="4"/>
            <ellipse cx="12" cy="12" rx="10" ry="4.5" transform="rotate(-28 12 12)"/>
          </svg>
        </div>
        <div class="brand-text">
          <span>ORBIT SIEM</span>
          <span class="brand-tag">SOC</span>
        </div>
      </div>
      <button class="icon-btn" type="button" onclick="toggleSidebar()" title="Thu gọn / mở rộng menu" aria-label="Toggle sidebar">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
      </button>
    </div>

    <nav class="sb-nav">
      <div class="nav-section-title">Monitor</div>
      <button class="sb-item active" data-nav="view-overview" onclick="switchView('overview', 'SOC Overview', 'Monitor', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg>
        <span class="nav-label">SOC Overview</span>
      </button>
      <button class="sb-item" data-nav="view-events" onclick="switchView('events', 'Event Explorer', 'Monitor', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 6h16M4 12h16M4 18h10"/></svg>
        <span class="nav-label">Event Explorer</span>
      </button>
      <button class="sb-item" data-nav="view-alerts" onclick="switchView('alerts', 'Alert Management', 'Monitor', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>
        <span class="nav-label">Alert Management</span>
      </button>

      <div class="nav-section-title">Investigate</div>
      <button class="sb-item" data-nav="dash-3" onclick="selectDashboard('soc-dashboard-3-investigation', 'Threat Investigation', 'Investigate', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
        <span class="nav-label">Threat Investigation</span>
      </button>
      <button class="sb-item" data-nav="view-inv" onclick="switchView('inv', 'IP Investigation', 'Investigate', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 3v18M3 12h18"/></svg>
        <span class="nav-label">IP Investigation</span>
      </button>

      <div class="nav-section-title">Detection Engineering</div>
      <button class="sb-item" data-nav="view-detections" onclick="switchView('detections', 'Detection Rules', 'Detection Engineering', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3l8 4v5c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V7l8-4z"/><path d="M9 12l2 2 4-4"/></svg>
        <span class="nav-label">Detection Rules</span>
      </button>

      <div class="nav-section-title">Respond</div>
      <button class="sb-item" data-nav="view-ops" onclick="switchView('ops', 'Operations & Response', 'Respond', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
        <span class="nav-label">Operations &amp; Response</span>
      </button>
      <button class="sb-item" data-nav="dash-4" onclick="selectDashboard('soc-dashboard-4-incidents', 'Incident Management', 'Respond', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
        <span class="nav-label">Incident Management</span>
      </button>
      <button class="sb-item" data-nav="dash-5" onclick="selectDashboard('soc-dashboard-5-response', 'Response Center', 'Respond', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>
        <span class="nav-label">Response Center</span>
      </button>

      <div class="nav-section-title">Administration</div>
      <button class="sb-item" data-nav="view-health" onclick="switchView('health', 'System Health', 'Administration', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
        <span class="nav-label">System Health</span>
      </button>
      <button class="sb-item" data-nav="dash-6" onclick="selectDashboard('soc-dashboard-6-reports', 'Security Reports', 'Administration', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg>
        <span class="nav-label">Security Reports</span>
      </button>
    </nav>

    <div class="sb-footer">
      <button class="health-trigger" type="button" id="healthTriggerBtn" onclick="openSystemHealthPage()" title="Mở trang giám sát System Health">
        <span class="health-left">
          <span class="dot warn" id="overallHealthDot"></span>
          <span class="sb-foot-label" id="overallHealthLabel">Checking...</span>
        </span>
        <span class="health-ratio" id="overallHealthRatio">-</span>
      </button>
      <div class="sb-foot-row">
        <button class="sb-foot-btn" type="button" onclick="openKeyModal()" title="Cấu hình SOC API Key">
          <span class="sb-foot-label">API Key</span>
        </button>
        <a class="sb-foot-btn" id="kibanaNativeLink" href="#" target="_blank" rel="noopener" title="Mở Kibana (6 Dashboards)">
          <span class="sb-foot-label">Kibana &nearr;</span>
        </a>
      </div>
    </div>
  </aside>

  <!-- MAIN WORKSPACE -->
  <div class="workspace">
    <header class="topbar">
      <div class="tb-left">
        <span class="tb-crumb" id="tbCrumb">Monitor</span>
        <span class="tb-sep">/</span>
        <span class="tb-title" id="tbTitle">SOC Overview</span>
        <span class="tb-filter-pill" id="tbDrillPill">
          <span id="tbDrillText"></span>
          <button type="button" onclick="clearKibanaDrillFilter()" title="Xóa bộ lọc drill-down" aria-label="Clear drill-down filter">&times;</button>
        </span>
      </div>

      <div class="tb-right">
        <!-- Native Overview Controls -->
        <div class="ctrl-group" id="overviewControls">
          <div class="seg-group" role="group" aria-label="Khoảng thời gian SOC Overview">
            <button type="button" class="seg-btn" data-ov-range="15m" onclick="setOverviewRange('15m', this)">15m</button>
            <button type="button" class="seg-btn" data-ov-range="1h" onclick="setOverviewRange('1h', this)">1h</button>
            <button type="button" class="seg-btn active" data-ov-range="24h" onclick="setOverviewRange('24h', this)">24h</button>
            <button type="button" class="seg-btn" data-ov-range="7d" onclick="setOverviewRange('7d', this)">7d</button>
            <button type="button" class="seg-btn" data-ov-range="30d" onclick="setOverviewRange('30d', this)">30d</button>
          </div>
          <button class="btn sm ghost" type="button" id="ovRefreshBtn" onclick="loadOverviewData()">Refresh</button>
          <button class="btn sm ghost" type="button" onclick="openKibanaOverview()" title="Mở Kibana Dashboard 1. SOC Overview">Kibana Overview</button>
        </div>

        <!-- Event Explorer Controls -->
        <div class="ctrl-group hidden" id="eventsControls">
          <div class="seg-group" role="group" aria-label="Khoảng thời gian Event Explorer">
            <button type="button" class="seg-btn" data-ev-range="15m" onclick="setEventsRange('15m')">15m</button>
            <button type="button" class="seg-btn" data-ev-range="1h" onclick="setEventsRange('1h')">1h</button>
            <button type="button" class="seg-btn active" data-ev-range="24h" onclick="setEventsRange('24h')">24h</button>
            <button type="button" class="seg-btn" data-ev-range="7d" onclick="setEventsRange('7d')">7d</button>
            <button type="button" class="seg-btn" data-ev-range="30d" onclick="setEventsRange('30d')">30d</button>
            <button type="button" class="seg-btn" data-ev-range="all" onclick="setEventsRange('all')">All</button>
          </div>
          <button class="btn sm ghost" type="button" id="evRefreshBtn" onclick="loadEventsData()">Refresh</button>
          <button class="btn sm ghost" type="button" onclick="openKibanaEventsFromExplorer()" title="Mở Kibana Dashboard 2. Security Events">Kibana Events</button>
        </div>

        <!-- Alert Management Controls -->
        <div class="ctrl-group hidden" id="alertsControls">
          <div class="seg-group" role="group" aria-label="Khoảng thời gian Alert Management">
            <button type="button" class="seg-btn" data-alr-range="15m" onclick="setAlertsRange('15m')">15m</button>
            <button type="button" class="seg-btn" data-alr-range="1h" onclick="setAlertsRange('1h')">1h</button>
            <button type="button" class="seg-btn" data-alr-range="24h" onclick="setAlertsRange('24h')">24h</button>
            <button type="button" class="seg-btn" data-alr-range="7d" onclick="setAlertsRange('7d')">7d</button>
            <button type="button" class="seg-btn" data-alr-range="30d" onclick="setAlertsRange('30d')">30d</button>
            <button type="button" class="seg-btn active" data-alr-range="all" onclick="setAlertsRange('all')">All</button>
          </div>
          <button class="btn sm ghost" type="button" id="alrRefreshBtn" onclick="loadAlertsData()">Refresh</button>
          <button class="btn sm" type="button" onclick="runDetectionFromAlerts()">Run Detection</button>
        </div>

        <!-- Detection Engineering Controls -->
        <div class="ctrl-group hidden" id="detectionsControls">
          <span class="role-pill" id="detRoleBadge">Role: -</span>
          <span class="badge neutral num" id="detVersionBadge">v-</span>
          <button class="btn sm ghost" type="button" id="detRefreshBtn" onclick="loadDetectionsData()">Refresh</button>
          <button class="btn sm" type="button" id="detRunCycleBtn" onclick="runDetectionFromRules()">Run Detection</button>
        </div>

        <!-- Kibana Embed Controls -->
        <div class="ctrl-group hidden" id="dashControls">
          <select id="dashTimeRange" onchange="reloadDashboardIframe(true)" aria-label="Khoảng thời gian Kibana">
            <option value="now-15m">15m</option>
            <option value="now-1h">1h</option>
            <option value="now-24h" selected>24h</option>
            <option value="now-7d">7d</option>
            <option value="now-30d">30d</option>
          </select>
          <button class="btn sm ghost" type="button" onclick="reloadDashboardIframe(true)">Refresh</button>
          <a id="openDashTab" href="#" target="_blank" rel="noopener" class="btn sm ghost">Open Tab &nearr;</a>
        </div>

        <!-- System Health Controls -->
        <div class="ctrl-group hidden" id="healthControls">
          <button class="btn sm ghost" type="button" onclick="loadSystemHealthPage()">Refresh Telemetry</button>
        </div>

        <!-- Contextual NOVA Assistant Trigger -->
        <button class="nova-toggle-btn" id="novaToggleBtn" type="button" onclick="toggleNovaDrawer()" aria-expanded="false" aria-controls="novaDrawer">
          <span class="dot warn" id="novaBtnDot"></span>
          <span>Ask NOVA</span>
        </button>
      </div>
    </header>

    <div class="body-split">
      <main class="main">
        <!-- VIEW 1: NATIVE SOC OVERVIEW (Default View — Powered 100% by GET /api/overview) -->
        <div id="view-overview" class="view active">
          <div class="page-pad">
            <!-- Inline Non-Blocking Auth / Error / Empty State Banner -->
            <div class="state-banner" id="ovStateBanner" role="status">
              <div>
                <div class="state-banner-title" id="ovBannerTitle"></div>
                <div class="state-banner-sub" id="ovBannerSub"></div>
              </div>
              <div id="ovBannerActions" style="display:flex;gap:8px;flex-wrap:wrap;"></div>
            </div>

            <!-- Canonical Model & Reconciliation Strip -->
            <div class="ov-meta-bar" id="ovMetaBar">
              <div class="ov-meta-items">
                <span>Window: <strong class="num" id="ovMetaWindow">-</strong></span>
                <span>Bucket: <strong class="mono" id="ovMetaBucket">-</strong></span>
                <span>Canonical 1:1 / Raw ES Docs: <strong class="num" id="ovMetaReconcile">-</strong></span>
              </div>
              <span id="ovMetaUpdated" class="num">Ready</span>
            </div>

            <!-- 6 KPI CARDS (Grouped into Security Telemetry vs SOC Operations) -->
            <section class="ov-kpi-groups" aria-label="Key Performance Indicators">
              <div class="kpi-group-box">
                <div class="kpi-group-head">
                  <span class="kpi-group-tag">Security Telemetry</span>
                  <span class="kpi-group-note">WAF Events &amp; Correlated Alerts</span>
                </div>
                <div class="kpi-grid-3">
                  <!-- KPI 1 -->
                  <div class="kpi-card">
                    <div class="kpi-card-top">
                      <span class="kpi-title">Normalized Events</span>
                      <button type="button" class="kpi-info-btn" popovertarget="tip-kpi-1" popovertargetaction="show" aria-label="Định nghĩa Normalized Events" title="Canonical 1-request-1-event count">i</button>
                      <div id="tip-kpi-1" class="kpi-tip" popover="auto">
                        <div class="kpi-tip-title">Normalized Events (Entity: Event)</div>
                        <div id="tipBody1">Canonical 1-request-1-event count across ModSecurity, Nginx Access (ALLOW), and Nginx Error (SOC_BLOCKLIST).</div>
                        <div class="kpi-tip-src" id="tipSrc1">filebeat-*</div>
                      </div>
                    </div>
                    <div class="kpi-num-row">
                      <span class="kpi-value" id="ovKpiEvents">-</span>
                      <span class="kpi-unit">events</span>
                    </div>
                    <div class="kpi-sub" id="ovKpiEventsSub">Raw ES streams: -</div>
                  </div>

                  <!-- KPI 2 -->
                  <div class="kpi-card">
                    <div class="kpi-card-top">
                      <span class="kpi-title">Blocked / Alerted</span>
                      <button type="button" class="kpi-info-btn" popovertarget="tip-kpi-2" popovertargetaction="show" aria-label="Định nghĩa Blocked / Alerted" title="Intercepted security events split by BLOCK vs ALERT">i</button>
                      <div id="tip-kpi-2" class="kpi-tip" popover="auto">
                        <div class="kpi-tip-title">Blocked / Alerted (Entity: Event)</div>
                        <div id="tipBody2">Security events intercepted by WAF, separated into confirmed BLOCK (403) and ALERT.</div>
                        <div class="kpi-tip-src" id="tipSrc2">filebeat-* (waf.action)</div>
                      </div>
                    </div>
                    <div class="kpi-num-row">
                      <span class="kpi-value" id="ovKpiBlkAlr">-</span>
                      <span class="kpi-unit">events</span>
                    </div>
                    <div class="kpi-sub" id="ovKpiBlkAlrSub">
                      <span class="c-blk">BLK: -</span>
                      <span class="c-alr">ALR: -</span>
                    </div>
                  </div>

                  <!-- KPI 3 -->
                  <div class="kpi-card clickable" onclick="openAlertsWithFilters({ range: currentOverviewRange, status: 'ALL' })" title="Click to open Alert Management">
                    <div class="kpi-card-top">
                      <span class="kpi-title">Correlated Alerts</span>
                      <button type="button" class="kpi-info-btn" popovertarget="tip-kpi-3" popovertargetaction="show" onclick="event.stopPropagation()" aria-label="Định nghĩa Correlated Alerts" title="Unique alerts from Detection Engine">i</button>
                      <div id="tip-kpi-3" class="kpi-tip" popover="auto" onclick="event.stopPropagation()">
                        <div class="kpi-tip-title">Correlated Alerts (Entity: Alert)</div>
                        <div id="tipBody3">Unique alerts generated by Detection Engine rules DET-001..DET-006 in the selected window.</div>
                        <div class="kpi-tip-src" id="tipSrc3">soc-alerts</div>
                      </div>
                    </div>
                    <div class="kpi-num-row">
                      <span class="kpi-value" id="ovKpiAlerts">-</span>
                      <span class="kpi-unit">alerts</span>
                    </div>
                    <div class="kpi-sub" id="ovKpiAlertsSub">DET-001..DET-006</div>
                  </div>
                </div>
              </div>

              <div class="kpi-group-box ops">
                <div class="kpi-group-head">
                  <span class="kpi-group-tag">SOC Operations</span>
                  <span class="kpi-group-note">Triage, Active Queue &amp; Enforcement</span>
                </div>
                <div class="kpi-grid-3">
                  <!-- KPI 4 -->
                  <div class="kpi-card clickable" onclick="openAlertsWithFilters({ range: currentOverviewRange, status: 'ALL', severity: 'critical,high' })" title="Click to open High & Critical alerts">
                    <div class="kpi-card-top">
                      <span class="kpi-title">High-Severity Alerts</span>
                      <button type="button" class="kpi-info-btn" popovertarget="tip-kpi-4" popovertargetaction="show" onclick="event.stopPropagation()" aria-label="Định nghĩa High-Severity Alerts" title="Critical + High correlated alerts">i</button>
                      <div id="tip-kpi-4" class="kpi-tip" popover="auto" onclick="event.stopPropagation()">
                        <div class="kpi-tip-title">High-Severity Alerts (Entity: Alert)</div>
                        <div id="tipBody4">Correlated alerts classified Critical or High requiring SOC analyst triage.</div>
                        <div class="kpi-tip-src" id="tipSrc4">soc-alerts (critical + high)</div>
                      </div>
                    </div>
                    <div class="kpi-num-row">
                      <span class="kpi-value" id="ovKpiHighSev">-</span>
                      <span class="kpi-unit">alerts</span>
                    </div>
                    <div class="kpi-sub" id="ovKpiHighSevSub">
                      <span class="c-blk">Crit: -</span>
                      <span class="c-high">High: -</span>
                    </div>
                  </div>

                  <!-- KPI 5 -->
                  <div class="kpi-card">
                    <div class="kpi-card-top">
                      <span class="kpi-title">Open Incidents</span>
                      <button type="button" class="kpi-info-btn" popovertarget="tip-kpi-5" popovertargetaction="show" aria-label="Định nghĩa Open Incidents" title="Current active queue independent of time range">i</button>
                      <div id="tip-kpi-5" class="kpi-tip" popover="auto">
                        <div class="kpi-tip-title">Open Incidents — Current Queue (Entity: Incident)</div>
                        <div id="tipBody5">Active incidents in NEW, INVESTIGATING, or CONTAINED state regardless of creation date.</div>
                        <div class="kpi-tip-src" id="tipSrc5">soc-incidents (current active queue)</div>
                      </div>
                    </div>
                    <div class="kpi-num-row">
                      <span class="kpi-value" id="ovKpiOpenInc">-</span>
                      <span class="kpi-unit">queue</span>
                    </div>
                    <div class="kpi-sub" id="ovKpiOpenIncSub">Current Queue</div>
                  </div>

                  <!-- KPI 6 -->
                  <div class="kpi-card">
                    <div class="kpi-card-top">
                      <span class="kpi-title">Verified IP Blocks</span>
                      <button type="button" class="kpi-info-btn" popovertarget="tip-kpi-6" popovertargetaction="show" aria-label="Định nghĩa Verified IP Blocks" title="Live active WAF blocks and verified block actions">i</button>
                      <div id="tip-kpi-6" class="kpi-tip" popover="auto">
                        <div class="kpi-tip-title">Verified IP Blocks (Entity: Response)</div>
                        <div id="tipBody6">Active IPs enforced on WAF blocklist plus double-verified block actions in window.</div>
                        <div class="kpi-tip-src" id="tipSrc6">WAF blocklist &amp; soc-response-events</div>
                      </div>
                    </div>
                    <div class="kpi-num-row">
                      <span class="kpi-value" id="ovKpiBlocks">-</span>
                      <span class="kpi-unit">active WAF</span>
                    </div>
                    <div class="kpi-sub" id="ovKpiBlocksSub">Actions in range: -</div>
                  </div>
                </div>
              </div>
            </section>

            <!-- ROW 2: TRAFFIC TRENDS + SECURITY ACTION DISTRIBUTION -->
            <section class="ov-row-2">
              <div class="panel">
                <div class="panel-head">
                  <div class="panel-title-wrap">
                    <h3 class="panel-title">Traffic &amp; Security Action Trends</h3>
                    <div class="panel-sub" id="trendSub">All spikes preserved &bull; Click any time bucket to drill down into Security Events</div>
                  </div>
                  <div class="panel-actions">
                    <div class="seg-group" role="group" aria-label="Y-axis scale">
                      <button type="button" class="seg-btn active" id="scaleLinearBtn" onclick="setTrendScale('linear')">Linear</button>
                      <button type="button" class="seg-btn" id="scaleLogBtn" onclick="setTrendScale('logarithmic')">Log</button>
                    </div>
                  </div>
                </div>
                <div class="chart-box">
                  <canvas id="trendChartCanvas" aria-label="Traffic and Security Action Trends Chart"></canvas>
                  <div class="chart-empty" id="trendEmpty">No traffic events in selected time window.</div>
                </div>
              </div>

              <div class="panel">
                <div class="panel-head">
                  <div class="panel-title-wrap">
                    <h3 class="panel-title">Security Action Distribution</h3>
                    <div class="panel-sub">Confirmed enforcement vs alert-only telemetry</div>
                  </div>
                </div>
                <div class="action-dist-wrap">
                  <div class="doughnut-wrap">
                    <canvas id="actionChartCanvas" aria-label="Security Action Distribution Chart"></canvas>
                    <div class="doughnut-center">
                      <span class="dc-val" id="actionTotalCenter">0</span>
                      <span class="dc-lbl">Requests</span>
                    </div>
                  </div>
                  <div class="stat-list" id="actionBreakdownList"></div>
                </div>
                <div class="footnote-box">
                  <strong>BLOCK</strong> denotes confirmed HTTP 403 enforcement (ModSecurity or Nginx SOC blocklist); <strong>ALERT</strong> denotes rule match without blocking.
                </div>
              </div>
            </section>

            <!-- ROW 3: OWASP CRS RULE DISTRIBUTION + INCIDENT STATUS & RECENT INCIDENTS -->
            <section class="ov-row-3">
              <div class="panel">
                <div class="panel-head">
                  <div class="panel-title-wrap">
                    <h3 class="panel-title" id="crsTitle">OWASP CRS Rule Distribution</h3>
                    <div class="panel-sub" id="crsSub">Distinguishes exploit signatures, protocol enforcement, and blocklist hits</div>
                  </div>
                  <span class="badge neutral num" id="crsTotalBadge">0 classified</span>
                </div>
                <div class="chart-box sm">
                  <canvas id="crsChartCanvas" aria-label="OWASP CRS Rule Distribution Chart"></canvas>
                  <div class="chart-empty" id="crsEmpty">No classified OWASP CRS events in this time window.</div>
                </div>
                <div class="crs-list" id="crsBreakdownList"></div>
                <div class="footnote-box" id="crsNoteBox" style="display:none;"></div>
              </div>

              <div class="panel">
                <div class="panel-head">
                  <div class="panel-title-wrap">
                    <h3 class="panel-title">Incident Status &amp; Recent Queue</h3>
                    <div class="panel-sub">Lifecycle distribution across all tracked SOC incidents</div>
                  </div>
                  <button type="button" class="btn sm ghost" onclick="openOpsView()">Manage Queue &rarr;</button>
                </div>
                <div class="inc-status-strip" id="incStatusStrip">
                  <div class="inc-st-cell"><div class="inc-st-val" id="stNew">0</div><div class="inc-st-lbl">New</div></div>
                  <div class="inc-st-cell"><div class="inc-st-val" id="stInv">0</div><div class="inc-st-lbl">In Progress</div></div>
                  <div class="inc-st-cell"><div class="inc-st-val" id="stCon">0</div><div class="inc-st-lbl">Contained</div></div>
                  <div class="inc-st-cell"><div class="inc-st-val" id="stRes">0</div><div class="inc-st-lbl">Resolved</div></div>
                  <div class="inc-st-cell"><div class="inc-st-val" id="stCls">0</div><div class="inc-st-lbl">Closed</div></div>
                  <div class="inc-st-cell"><div class="inc-st-val" id="stFp">0</div><div class="inc-st-lbl">False Pos</div></div>
                </div>
                <div class="chart-box xs" style="margin-block-end:10px;">
                  <canvas id="incStatusChartCanvas" aria-label="Incident Status Distribution Chart"></canvas>
                </div>
                <div class="table-wrapper compact" tabindex="0" role="region" aria-label="Recent Incidents">
                  <table>
                    <thead>
                      <tr>
                        <th>Incident</th>
                        <th>Severity</th>
                        <th>Status</th>
                        <th>Source IP</th>
                        <th class="th-num">Events</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody id="ovRecentIncBody">
                      <tr><td colspan="6" style="color:var(--text-muted);">Loading...</td></tr>
                    </tbody>
                  </table>
                </div>
              </div>
            </section>

            <!-- ROW 4: TOP ATTACK SOURCE IPS + TOP TARGET WEBSITES -->
            <section class="ov-row-4">
              <div class="panel">
                <div class="panel-head">
                  <div class="panel-title-wrap">
                    <h3 class="panel-title">Top Attack Source IPs</h3>
                    <div class="panel-sub">Click any IP to open full IP Investigation profile &amp; attack timeline</div>
                  </div>
                </div>
                <div class="table-wrapper compact" tabindex="0" role="region" aria-label="Top Attack Source IPs">
                  <table>
                    <thead>
                      <tr>
                        <th>Source IP</th>
                        <th class="th-num">Events</th>
                        <th class="th-num">Blk / Alr</th>
                        <th>Categories</th>
                        <th>Max Sev</th>
                        <th>Scope</th>
                        <th>WAF</th>
                      </tr>
                    </thead>
                    <tbody id="ovTopIpsBody">
                      <tr><td colspan="7" style="color:var(--text-muted);">Loading...</td></tr>
                    </tbody>
                  </table>
                </div>
              </div>

              <div class="panel">
                <div class="panel-head">
                  <div class="panel-title-wrap">
                    <h3 class="panel-title">Top Target Websites</h3>
                    <div class="panel-sub">Click any hostname to drill down into Security Events</div>
                  </div>
                </div>
                <div class="table-wrapper compact" tabindex="0" role="region" aria-label="Top Target Websites">
                  <table>
                    <thead>
                      <tr>
                        <th>Target Hostname</th>
                        <th class="th-num">Requests</th>
                        <th class="th-num">Blocked</th>
                        <th class="th-num">Alerted</th>
                        <th class="th-num">Block %</th>
                      </tr>
                    </thead>
                    <tbody id="ovTopTargetsBody">
                      <tr><td colspan="5" style="color:var(--text-muted);">Loading...</td></tr>
                    </tbody>
                  </table>
                </div>
              </div>
            </section>
          </div>
        </div>

        <!-- VIEW 1B: NATIVE EVENT EXPLORER (Backend Paginated GET /api/events) -->
        <div id="view-events" class="view">
          <div class="page-pad">
            <div class="state-banner" id="evStateBanner" role="status">
              <div>
                <div class="state-banner-title" id="evBannerTitle"></div>
                <div class="state-banner-sub" id="evBannerSub"></div>
              </div>
              <div id="evBannerActions" style="display:flex;gap:8px;flex-wrap:wrap;"></div>
            </div>

            <!-- Filter & Search Bar -->
            <div class="panel">
              <div class="ev-filter-row">
                <input id="evSearchInput" class="ev-search-input" type="search" placeholder="Search URL, payload, WAF message, rule ID, transaction ID, or IP..." onkeydown="if(event.key==='Enter') applyEventFilters()"/>
                <select id="evActionFilter" aria-label="Filter by WAF Action" onchange="applyEventFilters()">
                  <option value="">All Actions</option>
                  <option value="BLOCK">BLOCK</option>
                  <option value="ALERT">ALERT</option>
                  <option value="ALLOW">ALLOW</option>
                </select>
                <select id="evDatasetFilter" aria-label="Filter by Log Stream" onchange="applyEventFilters()">
                  <option value="canonical">Canonical 1:1</option>
                  <option value="all">All Raw Streams</option>
                  <option value="waf.modsecurity">ModSecurity</option>
                  <option value="waf.nginx_access">Nginx Access</option>
                  <option value="waf.nginx_error">Nginx Error</option>
                </select>
                <select id="evSortFilter" aria-label="Sort by Timestamp" onchange="applyEventFilters()">
                  <option value="desc">Newest first</option>
                  <option value="asc">Oldest first</option>
                </select>
                <button class="btn sm" type="button" onclick="applyEventFilters()">Search</button>
                <button class="btn sm ghost" type="button" onclick="resetEventFilters()">Reset</button>
              </div>
              <div class="ev-filter-row">
                <input id="evIpFilter" class="ev-field-input mono" type="text" placeholder="Source IP (e.g. 192.168.26.135)" onkeydown="if(event.key==='Enter') applyEventFilters()"/>
                <input id="evStatusFilter" class="ev-field-input num" type="number" min="100" max="599" placeholder="HTTP Status (e.g. 403)" onkeydown="if(event.key==='Enter') applyEventFilters()"/>
                <input id="evRuleFilter" class="ev-field-input mono" type="text" placeholder="Rule ID (e.g. 942100)" onkeydown="if(event.key==='Enter') applyEventFilters()"/>
                <input id="evDomainFilter" class="ev-field-input mono" type="text" placeholder="Target Domain (e.g. juiceshop.lab.local)" onkeydown="if(event.key==='Enter') applyEventFilters()"/>
              </div>
              <div class="ev-chips-bar">
                <div class="ev-chip-list" id="evActiveChips">
                  <span style="font-size:11px;color:var(--text-dim);">No active sub-filters</span>
                </div>
                <div class="ev-facet-pills" id="evFacetPills">
                  <span class="num" style="font-size:11.5px;color:var(--text-muted);" id="evTotalSummary">0 events</span>
                </div>
              </div>
            </div>

            <!-- Master Table + Right Slide-Over Event Detail Inspector -->
            <div class="ev-split" id="evSplitContainer">
              <div class="panel" style="padding:12px 14px;">
                <div class="table-wrapper ev-table-wrap" tabindex="0" role="region" aria-label="Security Events Log Table">
                  <table>
                    <thead>
                      <tr>
                        <th>Timestamp</th>
                        <th>Action</th>
                        <th>Sev</th>
                        <th>Source IP</th>
                        <th>HTTP</th>
                        <th>Target &amp; Path</th>
                        <th>Rule / Attack</th>
                        <th>Correlations</th>
                      </tr>
                    </thead>
                    <tbody id="evTableBody">
                      <tr><td colspan="8" style="color:var(--text-muted);">Loading security events...</td></tr>
                    </tbody>
                  </table>
                </div>
                <div class="ev-pagination">
                  <div class="num" id="evPagInfo">Showing 0 of 0 events</div>
                  <div class="ev-pag-controls">
                    <label for="evPageSize" style="font-size:11.5px;">Rows:</label>
                    <select id="evPageSize" onchange="changeEventPageSize(this.value)" aria-label="Events per page">
                      <option value="25" selected>25</option>
                      <option value="50">50</option>
                      <option value="100">100</option>
                    </select>
                    <button class="btn sm ghost" type="button" id="evFirstBtn" onclick="goEventPage(1)">&laquo;</button>
                    <button class="btn sm ghost" type="button" id="evPrevBtn" onclick="goEventPage(evState.page - 1)">Prev</button>
                    <span class="num" id="evPageNum" style="padding-inline:6px;color:var(--text-sec);font-weight:600;">1 / 1</span>
                    <button class="btn sm ghost" type="button" id="evNextBtn" onclick="goEventPage(evState.page + 1)">Next</button>
                    <button class="btn sm ghost" type="button" id="evLastBtn" onclick="goEventPage(evState.maxPages)">&raquo;</button>
                  </div>
                </div>
              </div>

              <!-- Event Detail Inspector Panel -->
              <aside class="ev-detail-pane" id="evDetailPane" aria-label="Event Detail Inspector">
                <div class="ev-detail-head">
                  <div style="min-inline-size:0;">
                    <div style="font-size:12.5px;font-weight:700;color:var(--text-main);" id="evDetTitle">Event Inspector</div>
                    <div class="mono" style="font-size:11px;color:var(--text-muted);word-break:break-all;" id="evDetId">-</div>
                    <div class="ev-detail-meta" id="evDetBadges"></div>
                  </div>
                  <div style="display:flex;gap:5px;flex-shrink:0;flex-wrap:wrap;justify-content:flex-end;">
                    <button class="btn sm ghost" type="button" id="evDetIpBtn" onclick="drillDetailIp()">IP Profile</button>
                    <button class="btn sm ai" type="button" id="evDetNovaBtn" onclick="analyzeCurrentEventWithNova()">Ask NOVA</button>
                    <button class="icon-btn" type="button" onclick="closeEventDetail()" title="Close inspector" aria-label="Close event detail">&times;</button>
                  </div>
                </div>

                <div class="ev-tablist" role="tablist" aria-label="Event Detail Views" id="evDetailTablist" onkeydown="handleEvTabKeydown(event)">
                  <button type="button" role="tab" id="evTabBtnParsed" aria-selected="true" onclick="selectEvDetailTab('parsed')">Parsed ECS</button>
                  <button type="button" role="tab" id="evTabBtnRaw" aria-selected="false" onclick="selectEvDetailTab('raw')">Raw Log</button>
                  <button type="button" role="tab" id="evTabBtnJson" aria-selected="false" onclick="selectEvDetailTab('json')">JSON Viewer</button>
                  <button type="button" role="tab" id="evTabBtnCorr" aria-selected="false" onclick="selectEvDetailTab('corr')">Correlations <span id="evTabCorrCnt" class="num" style="color:var(--text-muted);"></span></button>
                </div>

                <div class="ev-tab-panels">
                  <div role="tabpanel" id="evPanelParsed" aria-labelledby="evTabBtnParsed" tabindex="0">
                    <div class="ev-tab-inner">
                      <div style="margin-block-end:8px;">
                        <input id="evEcsFieldSearch" type="search" style="inline-size:100%;" placeholder="Filter parsed ECS fields..." oninput="renderParsedEcsGroups()"/>
                      </div>
                      <div id="evParsedBody"></div>
                    </div>
                  </div>
                  <div role="tabpanel" id="evPanelRaw" aria-labelledby="evTabBtnRaw" hidden="until-found">
                    <div class="ev-tab-inner">
                      <div class="code-toolbar">
                        <span style="font-size:11.5px;color:var(--text-muted);">Original log message from Filebeat</span>
                        <div style="display:flex;gap:6px;">
                          <button class="btn sm ghost" type="button" onclick="toggleRawWrap()">Toggle Wrap</button>
                          <button class="btn sm ghost" type="button" onclick="copyTextValue('raw')">Copy Raw</button>
                        </div>
                      </div>
                      <pre class="code-surface wrap" id="evRawLogPre"></pre>
                    </div>
                  </div>
                  <div role="tabpanel" id="evPanelJson" aria-labelledby="evTabBtnJson" hidden="until-found">
                    <div class="ev-tab-inner">
                      <div class="code-toolbar">
                        <span style="font-size:11.5px;color:var(--text-muted);">Full Elasticsearch document (_index, _id, _source)</span>
                        <button class="btn sm ghost" type="button" onclick="copyTextValue('json')">Copy JSON</button>
                      </div>
                      <pre class="code-surface" id="evJsonPre"></pre>
                    </div>
                  </div>
                  <div role="tabpanel" id="evPanelCorr" aria-labelledby="evTabBtnCorr" hidden="until-found">
                    <div class="ev-tab-inner" id="evCorrBody"></div>
                  </div>
                </div>
              </aside>
            </div>
          </div>
        </div>

        <!-- VIEW 1C: NATIVE ALERT MANAGEMENT (Independent Entity — GET/PATCH /api/alerts) -->
        <div id="view-alerts" class="view">
          <div class="page-pad">
            <div class="state-banner" id="alrStateBanner" role="status">
              <div>
                <div class="state-banner-title" id="alrBannerTitle"></div>
                <div class="state-banner-sub" id="alrBannerSub"></div>
              </div>
              <div id="alrBannerActions" style="display:flex;gap:8px;flex-wrap:wrap;"></div>
            </div>

            <!-- Alert Queue Tabs & Structured Filters -->
            <div class="panel">
              <div class="queue-tabs" role="tablist" aria-label="Alert Status Queue">
                <button class="q-tab active" type="button" data-alr-tab="ACTIVE" onclick="setAlertStatusTab('ACTIVE')">Active <span class="q-cnt" id="alrCntActive">0</span></button>
                <button class="q-tab" type="button" data-alr-tab="OPEN" onclick="setAlertStatusTab('OPEN')">Open <span class="q-cnt" id="alrCntOpen">0</span></button>
                <button class="q-tab" type="button" data-alr-tab="ACKNOWLEDGED" onclick="setAlertStatusTab('ACKNOWLEDGED')">Acknowledged <span class="q-cnt" id="alrCntAck">0</span></button>
                <button class="q-tab" type="button" data-alr-tab="INVESTIGATING" onclick="setAlertStatusTab('INVESTIGATING')">Investigating <span class="q-cnt" id="alrCntInv">0</span></button>
                <button class="q-tab" type="button" data-alr-tab="RESOLVED" onclick="setAlertStatusTab('RESOLVED')">Resolved <span class="q-cnt" id="alrCntRes">0</span></button>
                <button class="q-tab" type="button" data-alr-tab="FALSE_POSITIVE" onclick="setAlertStatusTab('FALSE_POSITIVE')">False Positive <span class="q-cnt" id="alrCntFp">0</span></button>
                <button class="q-tab" type="button" data-alr-tab="ALL" onclick="setAlertStatusTab('ALL')">All <span class="q-cnt" id="alrCntAll">0</span></button>
              </div>
              <div class="ev-filter-row">
                <input id="alrSearchInput" class="ev-search-input" type="search" placeholder="Search Alert ID, rule name, description, incident ID, WAF rule, or IP..." onkeydown="if(event.key==='Enter') applyAlertFilters()"/>
                <select id="alrSevFilter" aria-label="Filter by Alert Severity" onchange="applyAlertFilters()">
                  <option value="">All Severities</option>
                  <option value="critical,high">Critical + High</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
                <select id="alrRuleFilter" aria-label="Filter by Detection Rule" onchange="applyAlertFilters()">
                  <option value="">All Rules (DET-001..006)</option>
                  <option value="DET-001">DET-001 — Single SQLi</option>
                  <option value="DET-002">DET-002 — Repeated SQLi</option>
                  <option value="DET-003">DET-003 — Multi-Vector</option>
                  <option value="DET-004">DET-004 — Recon + Exploit</option>
                  <option value="DET-005">DET-005 — Critical Exploitation</option>
                  <option value="DET-006">DET-006 — Suspicious Backend Hit</option>
                </select>
                <select id="alrAckFilter" aria-label="Filter by Acknowledgement" onchange="applyAlertFilters()">
                  <option value="">Ack: Any</option>
                  <option value="false">Unacknowledged</option>
                  <option value="true">Acknowledged</option>
                </select>
                <button class="btn sm" type="button" onclick="applyAlertFilters()">Filter</button>
                <button class="btn sm ghost" type="button" onclick="resetAlertFilters()">Reset</button>
              </div>
              <div class="ev-filter-row">
                <input id="alrIpFilter" class="ev-field-input mono" type="text" placeholder="Source IP (e.g. 192.168.26.135)" onkeydown="if(event.key==='Enter') applyAlertFilters()"/>
                <input id="alrAssigneeFilter" class="ev-field-input" type="text" placeholder="Assignee (or 'unassigned')" onkeydown="if(event.key==='Enter') applyAlertFilters()"/>
                <input id="alrIncidentFilter" class="ev-field-input mono" type="text" placeholder="Linked Incident (e.g. INC-2026-000031)" onkeydown="if(event.key==='Enter') applyAlertFilters()"/>
                <select id="alrSortFilter" aria-label="Sort Alerts" onchange="applyAlertFilters()">
                  <option value="desc">Newest first</option>
                  <option value="asc">Oldest first</option>
                </select>
              </div>
              <div class="ev-chips-bar">
                <div class="ev-chip-list" id="alrActiveChips">
                  <span style="font-size:11px;color:var(--text-dim);">Independent Alert triage queue — alert actions never modify Incident state</span>
                </div>
                <div class="ev-facet-pills" id="alrFacetSummary">
                  <span class="num" style="font-size:11.5px;color:var(--text-muted);">0 alerts</span>
                </div>
              </div>
            </div>

            <!-- Master Table + Alert Detail & Triage Inspector -->
            <div class="ev-split" id="alrSplitContainer">
              <div class="panel" style="padding:12px 14px;">
                <div class="table-wrapper ev-table-wrap" tabindex="0" role="region" aria-label="Correlated Alerts Queue">
                  <table>
                    <thead>
                      <tr>
                        <th>Timestamp</th>
                        <th>Alert ID</th>
                        <th>Sev</th>
                        <th>Detection Rule</th>
                        <th>Source IP</th>
                        <th>Status / Ack</th>
                        <th>Assignee</th>
                        <th>Incident</th>
                      </tr>
                    </thead>
                    <tbody id="alrTableBody">
                      <tr><td colspan="8" style="color:var(--text-muted);">Loading correlated alerts...</td></tr>
                    </tbody>
                  </table>
                </div>
                <div class="ev-pagination">
                  <div class="num" id="alrPagInfo">Showing 0 of 0 alerts</div>
                  <div class="ev-pag-controls">
                    <label for="alrPageSize" style="font-size:11.5px;">Rows:</label>
                    <select id="alrPageSize" onchange="changeAlertPageSize(this.value)" aria-label="Alerts per page">
                      <option value="25" selected>25</option>
                      <option value="50">50</option>
                      <option value="100">100</option>
                    </select>
                    <button class="btn sm ghost" type="button" id="alrFirstBtn" onclick="goAlertPage(1)">&laquo;</button>
                    <button class="btn sm ghost" type="button" id="alrPrevBtn" onclick="goAlertPage(alrState.page - 1)">Prev</button>
                    <span class="num" id="alrPageNum" style="padding-inline:6px;color:var(--text-sec);font-weight:600;">1 / 1</span>
                    <button class="btn sm ghost" type="button" id="alrNextBtn" onclick="goAlertPage(alrState.page + 1)">Next</button>
                    <button class="btn sm ghost" type="button" id="alrLastBtn" onclick="goAlertPage(alrState.maxPages)">&raquo;</button>
                  </div>
                </div>
              </div>

              <!-- Alert Detail & Triage Inspector -->
              <aside class="ev-detail-pane" id="alrDetailPane" aria-label="Alert Detail and Triage Inspector">
                <div class="ev-detail-head">
                  <div style="min-inline-size:0;">
                    <div style="font-size:12.5px;font-weight:700;color:var(--text-main);" id="alrDetTitle">Alert Inspector</div>
                    <div class="mono" style="font-size:11px;color:var(--text-muted);word-break:break-all;" id="alrDetId">-</div>
                    <div class="ev-detail-meta" id="alrDetBadges"></div>
                  </div>
                  <div style="display:flex;gap:5px;flex-shrink:0;flex-wrap:wrap;justify-content:flex-end;">
                    <button class="btn sm success" type="button" id="alrAckBtn" onclick="acknowledgeSelectedAlert()">Acknowledge</button>
                    <button class="btn sm ghost" type="button" id="alrDetIpBtn" onclick="drillAlertIp()">IP Profile</button>
                    <button class="btn sm ai" type="button" onclick="analyzeSelectedAlertWithNova()">Ask NOVA</button>
                    <button class="icon-btn" type="button" onclick="closeAlertDetail()" title="Close alert inspector" aria-label="Close alert detail">&times;</button>
                  </div>
                </div>

                <div class="ev-tablist" role="tablist" aria-label="Alert Detail Views" onkeydown="handleAlrTabKeydown(event)">
                  <button type="button" role="tab" id="alrTabBtnTriage" aria-selected="true" onclick="selectAlrDetailTab('triage')">Triage &amp; Details</button>
                  <button type="button" role="tab" id="alrTabBtnEvidence" aria-selected="false" onclick="selectAlrDetailTab('evidence')">Evidence <span id="alrTabEvCnt" class="num" style="color:var(--text-muted);"></span></button>
                  <button type="button" role="tab" id="alrTabBtnHistory" aria-selected="false" onclick="selectAlrDetailTab('history')">History <span id="alrTabHistCnt" class="num" style="color:var(--text-muted);"></span></button>
                  <button type="button" role="tab" id="alrTabBtnJson" aria-selected="false" onclick="selectAlrDetailTab('json')">Raw JSON</button>
                </div>

                <div class="ev-tab-panels">
                  <div role="tabpanel" id="alrPanelTriage" aria-labelledby="alrTabBtnTriage" tabindex="0">
                    <div class="ev-tab-inner" id="alrTriageBody"></div>
                  </div>
                  <div role="tabpanel" id="alrPanelEvidence" aria-labelledby="alrTabBtnEvidence" hidden="until-found">
                    <div class="ev-tab-inner" id="alrEvidenceBody"></div>
                  </div>
                  <div role="tabpanel" id="alrPanelHistory" aria-labelledby="alrTabBtnHistory" hidden="until-found">
                    <div class="ev-tab-inner" id="alrHistoryBody"></div>
                  </div>
                  <div role="tabpanel" id="alrPanelJson" aria-labelledby="alrTabBtnJson" hidden="until-found">
                    <div class="ev-tab-inner">
                      <div class="code-toolbar">
                        <span style="font-size:11.5px;color:var(--text-muted);">Alert document from soc-alerts</span>
                        <button class="btn sm ghost" type="button" onclick="copyAlertJson()">Copy JSON</button>
                      </div>
                      <pre class="code-surface" id="alrJsonPre"></pre>
                    </div>
                  </div>
                </div>
              </aside>
            </div>
          </div>
        </div>

        <!-- VIEW 1D: NATIVE DETECTION ENGINEERING (rules.json + Dry-Run + Versioning/Rollback + RBAC) -->
        <div id="view-detections" class="view">
          <div class="page-pad">
            <div class="state-banner" id="detStateBanner" role="status">
              <div>
                <div class="state-banner-title" id="detBannerTitle"></div>
                <div class="state-banner-sub" id="detBannerSub"></div>
              </div>
              <div id="detBannerActions" style="display:flex;gap:8px;flex-wrap:wrap;"></div>
            </div>

            <!-- 4 Real KPI Cards -->
            <section class="det-kpi-grid" aria-label="Detection Engineering Summary">
              <div class="kpi-card">
                <span class="kpi-title">Active Detection Rules</span>
                <div class="kpi-num-row">
                  <span class="kpi-value" style="color:var(--accent);" id="detKpiEnabled">-</span>
                  <span class="kpi-unit">of 6 rules</span>
                </div>
                <div class="kpi-sub" id="detKpiScanSub">Scan interval: -</div>
              </div>
              <div class="kpi-card">
                <span class="kpi-title">Config Version &amp; Snapshots</span>
                <div class="kpi-num-row">
                  <span class="kpi-value" style="color:var(--primary);" id="detKpiVer">v-</span>
                  <span class="kpi-unit" id="detKpiSnaps">- snapshots</span>
                </div>
                <div class="kpi-sub" id="detKpiUpdatedSub">Updated by: -</div>
              </div>
              <div class="kpi-card">
                <span class="kpi-title">MITRE ATT&amp;CK Coverage</span>
                <div class="kpi-num-row">
                  <span class="kpi-value" style="color:var(--secondary);" id="detKpiMitre">-</span>
                  <span class="kpi-unit">techniques</span>
                </div>
                <div class="kpi-sub" id="detKpiTacticsSub">- tactics mapped</div>
              </div>
              <div class="kpi-card clickable" onclick="openAlertsWithFilters({ range: 'all', status: 'ALL' })" title="View all generated alerts in Alert Management">
                <span class="kpi-title">Total Alerts Triggered</span>
                <div class="kpi-num-row">
                  <span class="kpi-value" id="detKpiAlerts">-</span>
                  <span class="kpi-unit">alerts</span>
                </div>
                <div class="kpi-sub" id="detKpiActiveAlertsSub">Active triage: -</div>
              </div>
            </section>

            <!-- Master-Detail Split: Rules Catalog + History (Left) & Rule Workbench Inspector (Right) -->
            <div class="ev-split detail-open" id="detSplitContainer">
              <div class="det-sub-grid">
                <div class="panel" style="padding:12px 14px;">
                  <div class="panel-head">
                    <div class="panel-title-wrap">
                      <h3 class="panel-title">Detection Rules Repository</h3>
                      <div class="panel-sub">Backed by <span class="mono">/opt/soc-platform/configs/detection-rules/rules.json</span> &bull; Hot-reloaded every scan cycle</div>
                    </div>
                  </div>
                  <div class="table-wrapper" style="max-block-size:none;" tabindex="0" role="region" aria-label="Detection Rules Table">
                    <table>
                      <thead>
                        <tr>
                          <th>Rule</th>
                          <th>Severity</th>
                          <th>Threshold / Window</th>
                          <th>MITRE ATT&amp;CK</th>
                          <th class="th-num">Alerts</th>
                          <th>Enabled</th>
                        </tr>
                      </thead>
                      <tbody id="detRulesTableBody">
                        <tr><td colspan="6" style="color:var(--text-muted);">Loading detection rules...</td></tr>
                      </tbody>
                    </table>
                  </div>
                </div>

                <!-- Version History & Global Audit Log -->
                <div class="panel" style="padding:12px 14px;">
                  <div class="panel-head" style="margin-block-end:8px;">
                    <div class="panel-title-wrap">
                      <h3 class="panel-title">Version History &amp; Change Audit</h3>
                      <div class="panel-sub">Archived immutable snapshots (<span class="mono">history/rules_v*.json</span>) &amp; <span class="mono">soc-detection-actions</span></div>
                    </div>
                    <div class="seg-group" role="tablist" aria-label="History or Audit View">
                      <button type="button" class="seg-btn active" id="detHistTabSnaps" onclick="setDetLowerTab('snapshots')">Snapshots <span id="detSnapCnt" class="num"></span></button>
                      <button type="button" class="seg-btn" id="detHistTabAudit" onclick="setDetLowerTab('audit')">Audit Log <span id="detAuditCnt" class="num"></span></button>
                    </div>
                  </div>
                  <div id="detLowerSnapshots">
                    <div class="table-wrapper compact" style="max-block-size:230px;" tabindex="0" role="region" aria-label="Rule Version Snapshots">
                      <table>
                        <thead>
                          <tr>
                            <th>Version</th>
                            <th>Archived</th>
                            <th>Actor</th>
                            <th>Enabled</th>
                            <th>Change Note</th>
                            <th>Action</th>
                          </tr>
                        </thead>
                        <tbody id="detHistoryTableBody">
                          <tr><td colspan="6" style="color:var(--text-muted);">Loading version history...</td></tr>
                        </tbody>
                      </table>
                    </div>
                  </div>
                  <div id="detLowerAudit" style="display:none;">
                    <div class="table-wrapper compact" style="max-block-size:230px;" tabindex="0" role="region" aria-label="Detection Audit Log">
                      <table>
                        <thead>
                          <tr>
                            <th>Timestamp</th>
                            <th>Action</th>
                            <th>Rule</th>
                            <th>Actor</th>
                            <th>Version</th>
                            <th>Summary</th>
                          </tr>
                        </thead>
                        <tbody id="detGlobalAuditBody">
                          <tr><td colspan="6" style="color:var(--text-muted);">Loading audit log...</td></tr>
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              </div>

              <!-- Right Rule Engineering Workbench Inspector -->
              <aside class="ev-detail-pane" id="detDetailPane" aria-label="Detection Rule Workbench">
                <div class="ev-detail-head">
                  <div style="min-inline-size:0;">
                    <div style="font-size:12.5px;font-weight:700;color:var(--text-main);" id="detInspectorTitle">Select a Detection Rule</div>
                    <div class="mono" style="font-size:11px;color:var(--text-muted);" id="detInspectorSub">-</div>
                    <div class="ev-detail-meta" id="detInspectorBadges"></div>
                  </div>
                  <div style="display:flex;gap:5px;flex-shrink:0;flex-wrap:wrap;justify-content:flex-end;">
                    <button class="btn sm ghost" type="button" id="detViewAlertsBtn" onclick="drillDetectionRuleAlerts()">View Alerts &rarr;</button>
                    <button class="btn sm ai" type="button" onclick="analyzeSelectedRuleWithNova()">Ask NOVA</button>
                  </div>
                </div>

                <div class="ev-tablist" role="tablist" aria-label="Detection Rule Inspector Tabs" onkeydown="handleDetTabKeydown(event)">
                  <button type="button" role="tab" id="detTabBtnConfig" aria-selected="true" onclick="selectDetDetailTab('config')">Config &amp; Tuning</button>
                  <button type="button" role="tab" id="detTabBtnLogic" aria-selected="false" onclick="selectDetDetailTab('logic')">Logic &amp; FP</button>
                  <button type="button" role="tab" id="detTabBtnDryrun" aria-selected="false" onclick="selectDetDetailTab('dryrun')">Dry-Run</button>
                  <button type="button" role="tab" id="detTabBtnHistory" aria-selected="false" onclick="selectDetDetailTab('history')">Audit <span id="detRuleAudCnt" class="num" style="color:var(--text-muted);"></span></button>
                </div>

                <div class="ev-tab-panels">
                  <div role="tabpanel" id="detPanelConfig" aria-labelledby="detTabBtnConfig" tabindex="0">
                    <div class="ev-tab-inner" id="detConfigBody"></div>
                  </div>
                  <div role="tabpanel" id="detPanelLogic" aria-labelledby="detTabBtnLogic" hidden="until-found">
                    <div class="ev-tab-inner" id="detLogicBody"></div>
                  </div>
                  <div role="tabpanel" id="detPanelDryrun" aria-labelledby="detTabBtnDryrun" hidden="until-found">
                    <div class="ev-tab-inner" id="detDryrunBody"></div>
                  </div>
                  <div role="tabpanel" id="detPanelHistory" aria-labelledby="detTabBtnHistory" hidden="until-found">
                    <div class="ev-tab-inner" id="detRuleAuditBody"></div>
                  </div>
                </div>
              </aside>
            </div>
          </div>
        </div>

        <!-- VIEW 2: DEDICATED SYSTEM HEALTH PAGE (Powered by /api/health & /api/health/details) -->
        <div id="view-health" class="view">
          <div class="page-pad">
            <div class="health-hero">
              <div class="health-hero-left">
                <div class="health-hero-row">
                  <h2 class="health-hero-title">ORBIT SIEM Pipeline &amp; Platform Health</h2>
                  <span class="badge neutral" id="hlOverallBadge">CHECKING</span>
                </div>
                <div style="font-size:12px;color:var(--text-muted);" id="hlCheckedAt">Last checked: -</div>
                <ul class="health-reasons" id="hlReasonsList"></ul>
              </div>
              <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <button class="btn sm ghost" type="button" onclick="loadSystemHealthPage()">Re-check Now</button>
              </div>
            </div>

            <div class="state-banner warn" id="hlAuthBanner" role="status">
              <div>
                <div class="state-banner-title" id="hlAuthTitle">Operator Authorization Required for Detailed Telemetry</div>
                <div class="state-banner-sub" id="hlAuthSub">Public /api/health exposes coarse status only. Provide an Operator SOC API Key to inspect ingestion latency, shard allocation, and index counts via /api/health/details.</div>
              </div>
              <button class="btn sm" type="button" onclick="openKeyModal()">Configure API Key</button>
            </div>

            <div class="health-grid" id="hlComponentsGrid">
              <!-- 1. ModSecurity Ingestion -->
              <div class="health-card">
                <div class="hc-head">
                  <div>
                    <div class="hc-title">ModSecurity Log Ingestion</div>
                    <div class="hc-sub">Stream: <span class="mono">waf.modsecurity</span> (Filebeat &rarr; Ingest Pipeline)</div>
                  </div>
                  <span class="badge neutral" id="hlModsecBadge">-</span>
                </div>
                <div class="kv-grid">
                  <div class="kv-item"><div class="kv-k">Indexed Documents</div><div class="kv-v" id="hlModsecDocs">-</div></div>
                  <div class="kv-item"><div class="kv-k">Data Freshness</div><div class="kv-v" id="hlModsecAge">-</div></div>
                  <div class="kv-item"><div class="kv-k">Last Event (@timestamp)</div><div class="kv-v" id="hlModsecLast" style="font-size:11.5px;">-</div></div>
                  <div class="kv-item"><div class="kv-k">Ingestion Latency</div><div class="kv-v" id="hlModsecLat">-</div></div>
                </div>
              </div>

              <!-- 2. Nginx Ingestion -->
              <div class="health-card">
                <div class="hc-head">
                  <div>
                    <div class="hc-title">Nginx Log Ingestion</div>
                    <div class="hc-sub">Streams: <span class="mono">waf.nginx_access</span> &amp; <span class="mono">waf.nginx_error</span></div>
                  </div>
                  <span class="badge neutral" id="hlNginxBadge">-</span>
                </div>
                <div class="kv-grid">
                  <div class="kv-item"><div class="kv-k">Access Log Docs</div><div class="kv-v" id="hlNginxAccDocs">-</div></div>
                  <div class="kv-item"><div class="kv-k">Error / Blocklist Docs</div><div class="kv-v" id="hlNginxErrDocs">-</div></div>
                  <div class="kv-item"><div class="kv-k">Latest Age</div><div class="kv-v" id="hlNginxAge">-</div></div>
                  <div class="kv-item"><div class="kv-k">Ingestion Latency</div><div class="kv-v" id="hlNginxLat">-</div></div>
                </div>
                <div class="footnote-box" id="hlNginxDetail">Access / Error breakdown will appear once Operator telemetry loads.</div>
              </div>

              <!-- 3. SOC Backend & Detection Engine -->
              <div class="health-card">
                <div class="hc-head">
                  <div>
                    <div class="hc-title">SOC Backend API &amp; Detection Engine</div>
                    <div class="hc-sub">FastAPI :8000 &bull; Correlation loop &amp; rule repository</div>
                  </div>
                  <span class="badge neutral" id="hlBackendBadge">-</span>
                </div>
                <div class="kv-grid cols-3">
                  <div class="kv-item"><div class="kv-k">API Service</div><div class="kv-v" id="hlApiStatus">-</div></div>
                  <div class="kv-item"><div class="kv-k">Detection Loop</div><div class="kv-v" id="hlDetStatus">-</div></div>
                  <div class="kv-item"><div class="kv-k">Rules Enabled</div><div class="kv-v" id="hlDetRules">-</div></div>
                  <div class="kv-item"><div class="kv-k">Rules Version</div><div class="kv-v" id="hlDetVer">-</div></div>
                  <div class="kv-item"><div class="kv-k">Last Cycle Age</div><div class="kv-v" id="hlDetAge">-</div></div>
                  <div class="kv-item"><div class="kv-k">Failed Cycles</div><div class="kv-v" id="hlDetFail">-</div></div>
                </div>
              </div>

              <!-- 4. NOVA AI Microservice -->
              <div class="health-card">
                <div class="hc-head">
                  <div>
                    <div class="hc-title">NOVA AI Assistant</div>
                    <div class="hc-sub">Fault-isolated microservice (<span class="mono">127.0.0.1:8001</span>)</div>
                  </div>
                  <span class="badge neutral" id="hlNovaBadge">-</span>
                </div>
                <div class="kv-grid">
                  <div class="kv-item"><div class="kv-k">Service State</div><div class="kv-v" id="hlNovaState">-</div></div>
                  <div class="kv-item"><div class="kv-k">Active Model</div><div class="kv-v" id="hlNovaModel" style="font-size:12px;">-</div></div>
                  <div class="kv-item"><div class="kv-k">Execution Mode</div><div class="kv-v" id="hlNovaMode">-</div></div>
                  <div class="kv-item"><div class="kv-k">Read-Only Tools</div><div class="kv-v" id="hlNovaTools">-</div></div>
                </div>
                <div class="footnote-box">Fault isolation active: NOVA outage or quota exhaustion never interrupts SIEM ingestion, detection, or WAF response enforcement.</div>
              </div>

              <!-- 5. Elasticsearch Storage & Indices -->
              <div class="health-card span-2">
                <div class="hc-head">
                  <div>
                    <div class="hc-title">Elasticsearch Connectivity &amp; Index Storage</div>
                    <div class="hc-sub">Cluster health, shard allocation, and per-index document counts</div>
                  </div>
                  <span class="badge neutral" id="hlEsBadge">-</span>
                </div>
                <div class="kv-grid cols-3">
                  <div class="kv-item"><div class="kv-k">Cluster Status</div><div class="kv-v" id="hlEsCluster">-</div></div>
                  <div class="kv-item"><div class="kv-k">Nodes</div><div class="kv-v" id="hlEsNodes">-</div></div>
                  <div class="kv-item"><div class="kv-k">Active / Unassigned Shards</div><div class="kv-v" id="hlEsShards">-</div></div>
                </div>
                <div class="footnote-box" id="hlEsNote" style="display:none;"></div>
                <div class="table-wrapper compact" tabindex="0" role="region" aria-label="Elasticsearch Index Counts">
                  <table>
                    <thead>
                      <tr>
                        <th>Index Pattern / Name</th>
                        <th>Role in SIEM Pipeline</th>
                        <th class="th-num">Document Count</th>
                      </tr>
                    </thead>
                    <tbody id="hlIndicesBody">
                      <tr><td colspan="3" style="color:var(--text-muted);">Awaiting Operator telemetry...</td></tr>
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- VIEW 3: KIBANA LIVE EMBED (All 6 Dashboards Preserved) -->
        <div id="view-dash" class="view">
          <iframe id="kibanaFrame" class="dash-frame" src="" title="Kibana SOC Dashboard"></iframe>
        </div>

        <!-- VIEW 4: OPERATIONS & AUTOMATED RESPONSE -->
        <div id="view-ops" class="view">
          <div class="page-pad">
            <div class="ops-kpi-row">
              <div class="kpi-group-box">
                <div class="kpi-group-head">
                  <span class="kpi-group-tag">Incident Queue</span>
                  <span class="kpi-group-note">SOC Triage &amp; Lifecycle</span>
                </div>
                <div class="kpi-grid-3">
                  <div class="kpi-card" style="min-block-size:84px;">
                    <span class="kpi-title">Total Incidents</span>
                    <span class="kpi-value" id="kpiTotalInc">-</span>
                  </div>
                  <div class="kpi-card" style="min-block-size:84px;">
                    <span class="kpi-title">Open Queue</span>
                    <span class="kpi-value" style="color:var(--sev-medium);" id="kpiOpenInc">-</span>
                  </div>
                  <div class="kpi-card" style="min-block-size:84px;">
                    <span class="kpi-title">Open Critical</span>
                    <span class="kpi-value" style="color:var(--sev-critical);" id="kpiCritInc">-</span>
                  </div>
                </div>
              </div>
              <div class="kpi-group-box ops">
                <div class="kpi-group-head">
                  <span class="kpi-group-tag">Enforcement</span>
                  <span class="kpi-group-note">WAF Blocklist</span>
                </div>
                <div class="kpi-card" style="min-block-size:84px;">
                  <span class="kpi-title">Active Blocked IPs</span>
                  <span class="kpi-value" style="color:var(--primary);" id="kpiBlocked">-</span>
                </div>
              </div>
            </div>

            <div class="ev-split" id="incSplitContainer">
              <div class="panel" style="padding:12px 14px;">
                <div class="panel-head">
                  <div class="panel-title-wrap">
                    <h3 class="panel-title">Incident Management Queue</h3>
                    <div class="panel-sub">Click any incident to inspect Related Alerts, Attack Timeline, Response Verification, Notes &amp; Lifecycle Workflow</div>
                  </div>
                  <div class="panel-actions">
                    <button class="btn sm ai" type="button" onclick="triggerNovaShiftBriefing()">AI Shift Briefing</button>
                    <button class="btn sm" type="button" onclick="runDetectionNow()">Run Detection</button>
                    <button class="btn sm ghost" type="button" onclick="loadOpsData()">Refresh</button>
                  </div>
                </div>
                <div class="queue-tabs" role="tablist" aria-label="Lọc hàng đợi sự cố">
                  <button class="q-tab active" type="button" data-qtab="OPEN" onclick="setIncTab('OPEN', this)">Open <span class="q-cnt" id="cntOpen">0</span></button>
                  <button class="q-tab" type="button" data-qtab="RESOLVED" onclick="setIncTab('RESOLVED', this)">Resolved <span class="q-cnt" id="cntRes">0</span></button>
                  <button class="q-tab" type="button" data-qtab="CLOSED" onclick="setIncTab('CLOSED', this)">Closed <span class="q-cnt" id="cntClosed">0</span></button>
                  <button class="q-tab" type="button" data-qtab="FALSE_POSITIVE" onclick="setIncTab('FALSE_POSITIVE', this)">False Positive <span class="q-cnt" id="cntFp">0</span></button>
                  <button class="q-tab" type="button" data-qtab="ALL" onclick="setIncTab('ALL', this)">All <span class="q-cnt" id="cntAll">0</span></button>
                </div>
                <div class="table-wrapper ev-table-wrap" tabindex="0" role="region" aria-label="SOC Incidents Table">
                  <table>
                    <thead>
                      <tr>
                        <th>Incident ID</th>
                        <th>Title</th>
                        <th>Severity</th>
                        <th>Status</th>
                        <th>Source IP</th>
                        <th class="th-num">Events</th>
                        <th>Response</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody id="incTableBody">
                      <tr><td colspan="8" style="color:var(--text-muted);">Configure SOC API Key in the bottom-left sidebar to load incidents.</td></tr>
                    </tbody>
                  </table>
                </div>
              </div>

              <!-- Native Incident Detail & Workflow Inspector -->
              <aside class="ev-detail-pane" id="incDetailPane" aria-label="Incident Detail and Workflow Inspector">
                <div class="ev-detail-head">
                  <div style="min-inline-size:0;">
                    <div style="font-size:12.5px;font-weight:700;color:var(--text-main);" id="incDetTitle">Incident Case File</div>
                    <div class="mono" style="font-size:11px;color:var(--text-muted);word-break:break-all;" id="incDetId">-</div>
                    <div class="ev-detail-meta" id="incDetBadges"></div>
                  </div>
                  <div style="display:flex;gap:5px;flex-shrink:0;flex-wrap:wrap;justify-content:flex-end;">
                    <button class="btn sm ghost" type="button" id="incDetIpBtn" onclick="drillIncDetailIp()">IP Profile</button>
                    <button class="btn sm ai" type="button" onclick="analyzeSelectedIncidentWithNova()">Ask NOVA</button>
                    <button class="icon-btn" type="button" onclick="closeIncidentDetail()" title="Close incident detail" aria-label="Close incident detail">&times;</button>
                  </div>
                </div>
                <div id="incTransitionBar" style="padding:8px 14px;background:var(--bg-main);border-block-end:1px solid var(--border);display:flex;gap:6px;flex-wrap:wrap;align-items:center;"></div>

                <div class="ev-tablist" role="tablist" aria-label="Incident Detail Views" onkeydown="handleIncTabKeydown(event)">
                  <button type="button" role="tab" id="incTabBtnOverview" aria-selected="true" onclick="selectIncDetailTab('overview')">Overview &amp; Workflow</button>
                  <button type="button" role="tab" id="incTabBtnAlerts" aria-selected="false" onclick="selectIncDetailTab('alerts')">Alerts <span id="incTabAlrCnt" class="num" style="color:var(--text-muted);"></span></button>
                  <button type="button" role="tab" id="incTabBtnTimeline" aria-selected="false" onclick="selectIncDetailTab('timeline')">Timeline <span id="incTabTlCnt" class="num" style="color:var(--text-muted);"></span></button>
                  <button type="button" role="tab" id="incTabBtnResponses" aria-selected="false" onclick="selectIncDetailTab('responses')">Responses <span id="incTabRspCnt" class="num" style="color:var(--text-muted);"></span></button>
                  <button type="button" role="tab" id="incTabBtnAudit" aria-selected="false" onclick="selectIncDetailTab('audit')">Notes &amp; Audit <span id="incTabAudCnt" class="num" style="color:var(--text-muted);"></span></button>
                </div>

                <div class="ev-tab-panels">
                  <div role="tabpanel" id="incPanelOverview" aria-labelledby="incTabBtnOverview" tabindex="0">
                    <div class="ev-tab-inner" id="incDetOverviewBody"></div>
                  </div>
                  <div role="tabpanel" id="incPanelAlerts" aria-labelledby="incTabBtnAlerts" hidden="until-found">
                    <div class="ev-tab-inner" id="incDetAlertsBody"></div>
                  </div>
                  <div role="tabpanel" id="incPanelTimeline" aria-labelledby="incTabBtnTimeline" hidden="until-found">
                    <div class="ev-tab-inner" id="incDetTimelineBody"></div>
                  </div>
                  <div role="tabpanel" id="incPanelResponses" aria-labelledby="incTabBtnResponses" hidden="until-found">
                    <div class="ev-tab-inner" id="incDetResponsesBody"></div>
                  </div>
                  <div role="tabpanel" id="incPanelAudit" aria-labelledby="incTabBtnAudit" hidden="until-found">
                    <div class="ev-tab-inner" id="incDetAuditBody"></div>
                  </div>
                </div>
              </aside>
            </div>

            <div class="panel">
              <div class="panel-head">
                <div class="panel-title-wrap">
                  <h3 class="panel-title">Active WAF IP Blocklist</h3>
                  <div class="panel-sub">Enforced on WAF node <span class="mono">/etc/nginx/soc/blocklist.conf</span></div>
                </div>
                <button class="btn sm ghost" type="button" onclick="loadOpsData()">Refresh</button>
              </div>
              <div class="table-wrapper compact" tabindex="0" role="region" aria-label="Active WAF Blocklist">
                <table>
                  <thead>
                    <tr>
                      <th>Source IP</th>
                      <th>Incident</th>
                      <th>Reason</th>
                      <th>Expires (UTC)</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody id="blkTableBody">
                    <tr><td colspan="5" style="color:var(--text-muted);">No data loaded yet.</td></tr>
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>

        <!-- VIEW 5: IP INVESTIGATION -->
        <div id="view-inv" class="view">
          <div class="page-pad">
            <div class="panel">
              <div class="panel-head">
                <div class="panel-title-wrap">
                  <h3 class="panel-title">IP Investigation &amp; Attack Profile</h3>
                  <div class="panel-sub">Cross-source canonical timeline, WAF rule hits, incidents, and live blocklist status</div>
                </div>
                <div class="panel-actions">
                  <button class="btn sm ai" type="button" onclick="analyzeCurrentIpWithNova()">Analyze IP with NOVA</button>
                  <button class="btn sm danger" type="button" onclick="blockCurrentIp()">Block IP</button>
                </div>
              </div>
              <div style="display:flex;gap:8px;margin-block-end:14px;flex-wrap:wrap;">
                <input id="invIpInput" value="192.168.26.135" placeholder="Enter IPv4 address (e.g. 192.168.26.135)" style="inline-size:280px;" onkeydown="if(event.key==='Enter') investigateIp()"/>
                <button class="btn sm" type="button" onclick="investigateIp()">Investigate IP</button>
              </div>
              <div id="invSummary" style="color:var(--text-muted);font-size:12.5px;">Enter an IP address and click Investigate IP to load its canonical profile and attack timeline.</div>
            </div>

            <div class="panel">
              <div class="panel-head">
                <div class="panel-title-wrap">
                  <h3 class="panel-title">Canonical Attack Timeline</h3>
                  <div class="panel-sub">Deduplicated events ordered newest first</div>
                </div>
              </div>
              <div class="table-wrapper" tabindex="0" role="region" aria-label="IP Attack Timeline">
                <table>
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Dataset</th>
                      <th>Method</th>
                      <th>URL</th>
                      <th class="th-num">HTTP</th>
                      <th>Action</th>
                      <th>Attack Type</th>
                      <th>Rule ID</th>
                    </tr>
                  </thead>
                  <tbody id="invTimelineBody">
                    <tr><td colspan="8" style="color:var(--text-muted);">No timeline loaded.</td></tr>
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      </main>

      <!-- CONTEXTUAL NOVA AI INVESTIGATION DRAWER (Non-Modal Side Panel) -->
      <aside class="nova-drawer" id="novaDrawer" aria-label="NOVA AI Investigation Assistant">
        <div class="nova-head">
          <div class="nova-head-title">
            <span class="dot warn" id="novaDrawerDot"></span>
            <span>NOVA Investigation Assistant</span>
          </div>
          <div style="display:flex;gap:4px;">
            <button class="btn sm ghost" type="button" onclick="toggleNovaHistory()">History</button>
            <button class="btn sm ghost" type="button" onclick="startNewChat()">+ New</button>
            <button class="icon-btn" type="button" onclick="toggleNovaWidth()" title="Mở rộng / thu hẹp" aria-label="Resize NOVA drawer">&harr;</button>
            <button class="icon-btn" type="button" onclick="closeNovaDrawer()" title="Đóng NOVA" aria-label="Close NOVA drawer">&times;</button>
          </div>
        </div>

        <div class="nova-ctx-bar" id="novaCtxBar">
          <span id="novaCtxText"></span>
          <button class="btn sm ghost" type="button" onclick="clearNovaContext()" style="padding:2px 6px;font-size:10.5px;">Clear</button>
        </div>

        <div id="novaDegradedWarn" class="nova-warn"></div>
        <div class="nova-history-panel" id="novaHistoryPanel">
          <div style="font-size:10.5px;color:var(--text-dim);text-transform:uppercase;margin-block-end:5px;font-weight:700;">Recent Conversations</div>
          <div id="convList"></div>
        </div>

        <div class="chat-messages" id="chatMessages">
          <div class="msg assistant">
            Xin chào! Tôi là <strong>NOVA</strong>, trợ lý điều tra an ninh tích hợp trong <strong>ORBIT SIEM</strong>. Bạn có thể bấm nút <strong>NOVA</strong> ngay trên từng Incident, dùng <strong>AI Shift Briefing</strong>, hoặc đặt câu hỏi trực tiếp bên dưới.
          </div>
        </div>

        <div class="quick-prompts">
          <button class="qp-btn" type="button" onclick="triggerNovaShiftBriefing()">Shift Briefing</button>
          <button class="qp-btn" type="button" onclick="sendQuickPrompt('Liệt kê và xếp hạng ưu tiên các Incident mức High và Critical đang mở.')">Prioritize Incidents</button>
          <button class="qp-btn" type="button" onclick="sendQuickPrompt('Kiểm tra danh sách IP đang bị chặn trên WAF và lịch sử phản ứng gần nhất.')">WAF Blocklist</button>
        </div>

        <div class="chat-input-bar">
          <input id="novaInput" placeholder="Ask NOVA about an incident, CRS rule, or source IP..." onkeydown="if(event.key==='Enter') sendNovaMsg()"/>
          <button class="btn sm" id="novaSendBtn" type="button" onclick="sendNovaMsg()">Send</button>
        </div>
        <div class="nova-foot-note">Read-Only Mode &bull; NOVA queries &amp; investigates only, never modifies WAF state</div>
      </aside>
    </div>
  </div>
</div>

<!-- NATIVE MODAL DIALOGS -->
<dialog class="soc-dialog" id="keyModal" closedby="any" aria-labelledby="keyModalTitle">
  <h1 id="keyModalTitle">Configure SOC API Key</h1>
  <p style="font-size:12px;color:var(--text-muted);margin-block-start:0;">
    Paste <code class="mono">SOC_API_KEY</code> (Operator) or <code class="mono">SOC_READONLY_KEY</code> (Viewer) from <code class="mono">/opt/soc-platform/secrets/soc.env</code>. Stored locally in browser storage only.
  </p>
  <input id="apiKeyInput" type="password" style="inline-size:100%;" placeholder="Paste X-SOC-API-Key" autofocus/>
  <div class="dialog-actions">
    <button class="btn sm ghost" type="button" onclick="clearApiKey()">Clear Key</button>
    <button class="btn sm ghost" type="button" onclick="document.getElementById('keyModal').close()">Cancel</button>
    <button class="btn sm" type="button" onclick="saveApiKey()">Save &amp; Connect</button>
  </div>
</dialog>

<dialog class="soc-dialog danger" id="blockModal" closedby="closerequest" aria-labelledby="blockModalTitle">
  <h1 id="blockModalTitle">Confirm WAF IP Block</h1>
  <div class="modal-meta">
    <div><div class="meta-k">Source IP</div><div class="meta-v" id="bmIp">-</div></div>
    <div><div class="meta-k">Incident ID</div><div class="meta-v" id="bmInc">-</div></div>
    <div><div class="meta-k">Severity</div><div class="meta-v" id="bmSev">-</div></div>
    <div><div class="meta-k">WAF Enforcement Node</div><div class="meta-v">192.168.26.152 (Nginx)</div></div>
  </div>

  <label class="field-label">Block Duration (TTL)</label>
  <div class="ttl-grid" id="ttlGrid">
    <button type="button" class="ttl-opt selected" data-ttl="15" onclick="selectTtl(15, this)">15m</button>
    <button type="button" class="ttl-opt" data-ttl="60" onclick="selectTtl(60, this)">1h</button>
    <button type="button" class="ttl-opt" data-ttl="1440" onclick="selectTtl(1440, this)">24h</button>
    <button type="button" class="ttl-opt" data-ttl="10080" onclick="selectTtl(10080, this)">7d</button>
    <button type="button" class="ttl-opt perm" data-ttl="0" onclick="selectTtl(0, this)">Permanent</button>
  </div>
  <div class="perm-note" id="permNote">
    Permanent block: IP stays in /etc/nginx/soc/blocklist.conf without automatic expiry until manually unblocked by a SOC Operator.
  </div>

  <label class="field-label" style="margin-block-start:10px;" for="bmReason">Reason (recorded in Audit Trail)</label>
  <input id="bmReason" type="text" style="inline-size:100%;" placeholder="Enter block justification..."/>

  <div class="dialog-actions">
    <button class="btn sm ghost" type="button" autofocus onclick="document.getElementById('blockModal').close()">Cancel</button>
    <button class="btn sm danger" type="button" id="bmSubmitBtn" onclick="confirmBlockIp()">Confirm Block</button>
  </div>
</dialog>

<dialog class="soc-dialog" id="fpModal" closedby="closerequest" aria-labelledby="fpModalTitle">
  <h1 id="fpModalTitle" style="color:var(--sev-medium);">Mark Incident as False Positive</h1>
  <div class="modal-meta">
    <div><div class="meta-k">Incident ID</div><div class="meta-v" id="fpInc">-</div></div>
    <div><div class="meta-k">Source IP</div><div class="meta-v" id="fpIp">-</div></div>
  </div>
  <p style="font-size:12px;color:var(--text-muted);margin:0 0 10px;">
    Moves the incident out of the Open Queue to <strong>False Positive</strong> and logs the justification in the Audit Trail for WAF/CRS rule tuning (audit records are preserved).
  </p>
  <label class="field-label">Common Justifications</label>
  <div class="fp-chips">
    <button type="button" class="fp-chip" onclick="setFpReason('False positive: OWASP CRS rule overly sensitive to legitimate traffic (needs rule exclusion).')">Overly sensitive CRS rule</button>
    <button type="button" class="fp-chip" onclick="setFpReason('False positive: Authorized internal security test / scanner.')">Authorized internal test</button>
    <button type="button" class="fp-chip" onclick="setFpReason('False positive: Triggered without exploitable payload.')">No exploitable payload</button>
  </div>
  <label class="field-label" for="fpReasonInput">Justification Note (Audit Log)</label>
  <input id="fpReasonInput" type="text" style="inline-size:100%;" placeholder="Enter false positive justification..."/>
  <div class="dialog-actions">
    <button class="btn sm ghost" type="button" autofocus onclick="document.getElementById('fpModal').close()">Cancel</button>
    <button class="btn sm warn" type="button" id="fpSubmitBtn" onclick="confirmFalsePositive()">Confirm False Positive</button>
  </div>
</dialog>

<dialog class="soc-dialog wide" id="auditModal" closedby="any" aria-labelledby="auditModalTitle">
  <div style="display:flex;justify-content:space-between;align-items:center;margin-block-end:10px;">
    <h1 id="auditModalTitle" style="margin:0;">Incident Audit Trail</h1>
    <button class="btn sm ghost" type="button" onclick="document.getElementById('auditModal').close()">Close</button>
  </div>
  <div class="table-wrapper compact" tabindex="0" role="region" aria-label="Incident Audit Trail">
    <table>
      <thead>
        <tr>
          <th>Timestamp</th>
          <th>Action</th>
          <th>Actor</th>
          <th>Transition</th>
          <th>Details</th>
        </tr>
      </thead>
      <tbody id="auditModalBody"></tbody>
    </table>
  </div>
</dialog>

<dialog class="soc-dialog wide" id="alertQuickModal" closedby="any" aria-labelledby="alertQuickTitle">
  <div style="display:flex;justify-content:space-between;align-items:center;margin-block-end:10px;">
    <h1 id="alertQuickTitle" style="margin:0;">Correlated Alert Details</h1>
    <button class="btn sm ghost" type="button" onclick="document.getElementById('alertQuickModal').close()">Close</button>
  </div>
  <div id="alertQuickBody"></div>
</dialog>

<dialog class="soc-dialog" id="rollbackModal" closedby="closerequest" aria-labelledby="rollbackModalTitle">
  <h1 id="rollbackModalTitle" style="color:var(--sev-medium);">Confirm Rules Version Rollback</h1>
  <div class="modal-meta">
    <div><div class="meta-k">Current Active Version</div><div class="meta-v" id="rbCurVer">-</div></div>
    <div><div class="meta-k">Restore Target Snapshot</div><div class="meta-v" id="rbTargetVer">-</div></div>
    <div><div class="meta-k">Snapshot Enabled Rules</div><div class="meta-v" id="rbTargetEnabled">-</div></div>
    <div><div class="meta-k">Archived By</div><div class="meta-v" id="rbTargetActor">-</div></div>
  </div>
  <p style="font-size:12px;color:var(--text-muted);margin:0 0 12px;">
    Rolling back archives the current <code class="mono">rules.json</code> first, validates the target snapshot against Pydantic schemas, writes a new incremented version, and records <code class="mono">RULE_ROLLED_BACK</code> in <code class="mono">soc-detection-actions</code>.
  </p>
  <div class="dialog-actions">
    <button class="btn sm ghost" type="button" autofocus onclick="document.getElementById('rollbackModal').close()">Cancel</button>
    <button class="btn sm warn" type="button" id="rbConfirmBtn" onclick="confirmRollbackVersion()">Confirm Rollback</button>
  </div>
</dialog>

<div class="toast" id="toastBox" role="status" aria-live="polite"></div>

<script>
const KIBANA_BASE = `http://${window.location.hostname}:5601`;
let currentDashId = 'soc-dashboard-2-events';
let currentConvId = null;
let currentView = 'overview';
let currentOverviewRange = '24h';
let currentTrendScale = 'linear';
let lastOverviewData = null;
let kibanaDrillOverride = null; // { fromIso, toIso, kql, label }

const charts = {
  trend: null,
  action: null,
  crs: null,
  incStatus: null,
};

const RANGE_TO_KIBANA = {
  '15m': 'now-15m',
  '1h': 'now-1h',
  '24h': 'now-24h',
  '7d': 'now-7d',
  '30d': 'now-30d',
};

const BUCKET_MS = {
  '1m': 60 * 1000,
  '5m': 5 * 60 * 1000,
  '1h': 60 * 60 * 1000,
  '6h': 6 * 60 * 60 * 1000,
  '12h': 12 * 60 * 60 * 1000,
};

document.getElementById('kibanaNativeLink').href = `${KIBANA_BASE}/app/dashboards`;

function getApiKey() { return localStorage.getItem('waf_soc_api_key') || ''; }
function authHeaders() { return { 'Content-Type': 'application/json', 'X-SOC-API-Key': getApiKey() }; }

/* Dialog light-dismiss fallback for browsers without closedby */
if (!('closedBy' in HTMLDialogElement.prototype)) {
  const outside = (e, d) => {
    const r = d.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  document.querySelectorAll('dialog[closedby="any"]').forEach(d => {
    let downOut = false;
    d.addEventListener('pointerdown', e => { downOut = outside(e, d); });
    d.addEventListener('pointerup', e => { if (downOut && outside(e, d)) d.close(); });
  });
}

/* Progressive feature check for native <input type="checkbox" switch> */
if (!('switch' in HTMLInputElement.prototype)) {
  document.documentElement.classList.add('no-native-switch');
}

/* Global Chart.js Dark Enterprise Defaults */
if (typeof Chart !== 'undefined') {
  Chart.defaults.color = '#94A3B8';
  Chart.defaults.borderColor = '#1C293B';
  Chart.defaults.font.family = '"Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif';
  Chart.defaults.font.size = 11;
  Chart.defaults.animation = false;
}

function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtNum(n) {
  if (n == null || Number.isNaN(Number(n))) return '-';
  return Number(n).toLocaleString('en-US');
}

function fmtShortTime(iso) {
  if (!iso) return 'No data';
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString('vi-VN', { hour12: false });
  } catch { return String(iso); }
}

function fmtBucketLabel(iso, range) {
  try {
    const d = new Date(iso);
    if (range === '15m' || range === '1h') {
      return d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
    }
    if (range === '24h') {
      return d.toLocaleString('en-GB', { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' });
    }
    return d.toLocaleString('en-GB', { month: 'short', day: '2-digit', hour: '2-digit' }) + 'h';
  } catch { return iso; }
}

function showToast(msg, type = 'ok') {
  const el = document.getElementById('toastBox');
  el.className = 'toast ' + type;
  el.innerText = msg;
  el.style.display = 'block';
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { el.style.display = 'none'; }, 4500);
}

/* Navigation & Layout */
function toggleSidebar() {
  document.getElementById('sidebar').classList.toggle('collapsed');
}

function setActiveNav(btnEl) {
  document.querySelectorAll('.sb-item').forEach(el => el.classList.remove('active'));
  document.getElementById('healthTriggerBtn').classList.remove('active');
  if (btnEl) btnEl.classList.add('active');
}

function openKeyModal() {
  document.getElementById('apiKeyInput').value = getApiKey();
  document.getElementById('keyModal').showModal();
}

function saveApiKey() {
  localStorage.setItem('waf_soc_api_key', document.getElementById('apiKeyInput').value.trim());
  document.getElementById('keyModal').close();
  showToast('SOC API Key saved. Reloading live telemetry.', 'ok');
  refreshSidebarHealth();
  if (currentView === 'overview') loadOverviewData();
  if (currentView === 'events') loadEventsData();
  if (currentView === 'alerts') loadAlertsData();
  if (currentView === 'detections') loadDetectionsData();
  if (currentView === 'health') loadSystemHealthPage();
  if (currentView === 'ops') loadOpsData();
  if (currentView === 'inv') investigateIp();
  loadNovaConversations();
}

function clearApiKey() {
  localStorage.removeItem('waf_soc_api_key');
  document.getElementById('apiKeyInput').value = '';
  document.getElementById('keyModal').close();
  refreshSidebarHealth();
  if (currentView === 'overview') loadOverviewData();
  if (currentView === 'events') loadEventsData();
  if (currentView === 'alerts') loadAlertsData();
  if (currentView === 'detections') loadDetectionsData();
  if (currentView === 'health') loadSystemHealthPage();
}

function updateTopbarControls(v) {
  document.getElementById('overviewControls').classList.toggle('hidden', v !== 'overview');
  document.getElementById('eventsControls').classList.toggle('hidden', v !== 'events');
  document.getElementById('alertsControls').classList.toggle('hidden', v !== 'alerts');
  document.getElementById('detectionsControls').classList.toggle('hidden', v !== 'detections');
  document.getElementById('dashControls').classList.toggle('hidden', v !== 'dash');
  document.getElementById('healthControls').classList.toggle('hidden', v !== 'health');
  if (v !== 'dash') {
    document.getElementById('tbDrillPill').classList.remove('show');
  } else if (kibanaDrillOverride) {
    document.getElementById('tbDrillText').innerText = kibanaDrillOverride.label;
    document.getElementById('tbDrillPill').classList.add('show');
  }
}

function switchView(v, title, crumb, btnEl) {
  currentView = v;
  ['overview', 'events', 'alerts', 'detections', 'health', 'dash', 'ops', 'inv'].forEach(x => {
    document.getElementById('view-' + x).classList.remove('active');
  });
  document.getElementById('view-' + v).classList.add('active');
  if (title) document.getElementById('tbTitle').innerText = title;
  if (crumb) document.getElementById('tbCrumb').innerText = crumb;
  updateTopbarControls(v);
  if (btnEl) setActiveNav(btnEl);

  if (v === 'overview') loadOverviewData();
  if (v === 'events') loadEventsData();
  if (v === 'alerts') loadAlertsData();
  if (v === 'detections') loadDetectionsData();
  if (v === 'health') {
    document.getElementById('healthTriggerBtn').classList.add('active');
    loadSystemHealthPage();
  }
  if (v === 'ops') {
    if (!getApiKey()) openKeyModal(); else loadOpsData();
  }
  if (v === 'inv') {
    if (!getApiKey()) openKeyModal();
  }
}

function openSystemHealthPage() {
  const navBtn = document.querySelector('[data-nav="view-health"]');
  switchView('health', 'System Health', 'Administration', navBtn);
}

function openOpsView() {
  const navBtn = document.querySelector('[data-nav="view-ops"]');
  switchView('ops', 'Operations & Response', 'Respond', navBtn);
}

function openKibanaOverview() {
  kibanaDrillOverride = null;
  document.getElementById('dashTimeRange').value = RANGE_TO_KIBANA[currentOverviewRange] || 'now-24h';
  selectDashboard('soc-dashboard-1-overview', '1. SOC Overview (Kibana)', 'Monitor', null);
}

function selectDashboard(dashId, title, crumb, btnEl, preserveDrill = false) {
  if (!preserveDrill) kibanaDrillOverride = null;
  currentDashId = dashId;
  switchView('dash', title, crumb, btnEl);
  reloadDashboardIframe(true);
}

function clearKibanaDrillFilter() {
  kibanaDrillOverride = null;
  document.getElementById('tbDrillPill').classList.remove('show');
  reloadDashboardIframe(true);
}

function drillDownSecurityEvents(opts) {
  kibanaDrillOverride = opts;
  const eventsNav = document.querySelector('[data-nav="dash-2"]');
  document.getElementById('dashTimeRange').value = RANGE_TO_KIBANA[currentOverviewRange] || 'now-24h';
  selectDashboard('soc-dashboard-2-events', 'Security Events', 'Monitor', eventsNav, true);
}

function reloadDashboardIframe(forceReset = false) {
  let gExpr;
  let aExpr = '()';
  if (kibanaDrillOverride) {
    const f = kibanaDrillOverride.fromIso || document.getElementById('dashTimeRange').value;
    const t = kibanaDrillOverride.toIso || 'now';
    gExpr = `(refreshInterval:(pause:!t,value:0),time:(from:'${f}',to:'${t}'))`;
    if (kibanaDrillOverride.kql) {
      const escaped = kibanaDrillOverride.kql.replace(/'/g, "''");
      aExpr = `(query:(language:kuery,query:'${escaped}'))`;
    }
    document.getElementById('tbDrillText').innerText = kibanaDrillOverride.label;
    document.getElementById('tbDrillPill').classList.add('show');
  } else {
    const from = document.getElementById('dashTimeRange').value;
    gExpr = `(refreshInterval:(pause:!f,value:10000),time:(from:'${from}',to:now))`;
    document.getElementById('tbDrillPill').classList.remove('show');
  }

  const gParam = encodeURIComponent(gExpr);
  const aParam = encodeURIComponent(aExpr);
  const embedUrl = `${KIBANA_BASE}/app/dashboards#/view/${currentDashId}?embed=true&_g=${gParam}&_a=${aParam}`;
  const fullUrl = `${KIBANA_BASE}/app/dashboards#/view/${currentDashId}?_g=${gParam}&_a=${aParam}`;
  document.getElementById('openDashTab').href = fullUrl;

  const frame = document.getElementById('kibanaFrame');
  if (forceReset) {
    frame.src = 'about:blank';
    setTimeout(() => { frame.src = embedUrl; }, 30);
  } else {
    frame.src = embedUrl;
  }
}

/* =========================================================
 * NATIVE SOC OVERVIEW (GET /api/overview?range=...)
 * ========================================================= */
function setOverviewBanner(show, tone, title, sub, actionsHtml = '') {
  const el = document.getElementById('ovStateBanner');
  el.className = 'state-banner' + (show ? ' show' : '') + (tone ? ' ' + tone : '');
  document.getElementById('ovBannerTitle').innerText = title || '';
  document.getElementById('ovBannerSub').innerText = sub || '';
  document.getElementById('ovBannerActions').innerHTML = actionsHtml;
}

function setOverviewRange(range, btnEl) {
  currentOverviewRange = range;
  document.querySelectorAll('[data-ov-range]').forEach(b => {
    b.classList.toggle('active', b.getAttribute('data-ov-range') === range);
  });
  loadOverviewData();
}

function setTrendScale(scale) {
  currentTrendScale = scale;
  document.getElementById('scaleLinearBtn').classList.toggle('active', scale === 'linear');
  document.getElementById('scaleLogBtn').classList.toggle('active', scale === 'logarithmic');
  if (lastOverviewData) renderTrendChart(lastOverviewData);
}

function destroyChart(key) {
  if (charts[key]) {
    charts[key].destroy();
    charts[key] = null;
  }
}

async function loadOverviewData() {
  const btn = document.getElementById('ovRefreshBtn');
  if (!getApiKey()) {
    setOverviewBanner(
      true,
      'warn',
      'SOC API Key Required for Live Telemetry',
      'ORBIT SIEM enforces API authentication on /api/overview. Configure a Viewer or Operator key to load live Elasticsearch aggregations.',
      `<button class="btn sm" type="button" onclick="openKeyModal()">Configure API Key</button>
       <button class="btn sm ghost" type="button" onclick="openKibanaOverview()">Open Kibana Overview</button>`
    );
    document.getElementById('ovMetaUpdated').innerText = 'Authentication required';
    return;
  }

  btn.disabled = true;
  document.getElementById('ovMetaUpdated').innerText = 'Loading Elasticsearch data...';
  try {
    const r = await fetch(`/api/overview?range=${encodeURIComponent(currentOverviewRange)}`, {
      headers: authHeaders(),
    });
    if (r.status === 401 || r.status === 403) {
      setOverviewBanner(
        true,
        'err',
        `Authentication Rejected (HTTP ${r.status})`,
        'The configured X-SOC-API-Key was rejected by SOC Backend. Update your API key to restore live telemetry.',
        `<button class="btn sm" type="button" onclick="openKeyModal()">Update API Key</button>`
      );
      document.getElementById('ovMetaUpdated').innerText = `HTTP ${r.status}`;
      return;
    }
    if (!r.ok) {
      const errBody = await r.json().catch(() => ({}));
      throw new Error(errBody.detail || `HTTP ${r.status}`);
    }

    const d = await r.json();
    lastOverviewData = d;
    renderOverview(d);
  } catch (err) {
    setOverviewBanner(
      true,
      'err',
      'Failed to Load SOC Overview Telemetry',
      `Backend error: ${err.message || err}. Verify soc-backend and Elasticsearch connectivity in System Health.`,
      `<button class="btn sm" type="button" onclick="loadOverviewData()">Retry</button>
       <button class="btn sm ghost" type="button" onclick="openSystemHealthPage()">Open System Health</button>`
    );
    document.getElementById('ovMetaUpdated').innerText = 'Error loading data';
  } finally {
    btn.disabled = false;
  }
}

function renderOverview(d) {
  const k = d.kpis || {};
  const rec = d.reconciliation || {};
  const totalEvents = Number(k.normalized_events?.value || 0);

  if (totalEvents === 0) {
    setOverviewBanner(
      true,
      'warn',
      `No WAF Traffic Events in Selected Window (${d.time_range})`,
      'Elasticsearch returned 0 normalized events for this period. Current Open Incidents and active WAF blocks remain displayed below.',
      d.time_range !== '30d'
        ? `<button class="btn sm ghost" type="button" onclick="setOverviewRange('30d')">Switch to 30d Window</button>`
        : ''
    );
  } else {
    setOverviewBanner(false, '', '', '', '');
  }

  // Metadata Strip
  document.getElementById('ovMetaWindow').innerText = `${fmtShortTime(d.from_iso)} → ${fmtShortTime(d.to_iso)}`;
  document.getElementById('ovMetaBucket').innerText = d.bucket_interval || '-';
  document.getElementById('ovMetaReconcile').innerText = `${fmtNum(rec.normalized_canonical_events)} / ${fmtNum(rec.raw_total_events_all_streams)}`;
  document.getElementById('ovMetaUpdated').innerText = `Synced ${new Date().toLocaleTimeString('en-GB')}`;

  // 6 KPI Cards + Exact Definitions in Toggletips
  const ne = k.normalized_events || {};
  document.getElementById('ovKpiEvents').innerText = fmtNum(ne.value);
  document.getElementById('ovKpiEventsSub').innerText = `Raw streams: ${fmtNum(ne.raw_all_streams_count)}`;
  if (ne.definition) document.getElementById('tipBody1').innerText = ne.definition;
  if (ne.source) document.getElementById('tipSrc1').innerText = ne.source;

  const ba = k.blocked_and_alerted || {};
  document.getElementById('ovKpiBlkAlr').innerText = fmtNum(ba.value);
  document.getElementById('ovKpiBlkAlrSub').innerHTML = `<span class="c-blk">BLK: ${fmtNum(ba.blocked)}</span><span class="c-alr">ALR: ${fmtNum(ba.alerted)}</span>`;
  if (ba.definition) document.getElementById('tipBody2').innerText = ba.definition;
  if (ba.source) document.getElementById('tipSrc2').innerText = ba.source;

  const ca = k.correlated_alerts || {};
  document.getElementById('ovKpiAlerts').innerText = fmtNum(ca.value);
  document.getElementById('ovKpiAlertsSub').innerText = `Window: ${d.time_range} (DET-001..006)`;
  if (ca.definition) document.getElementById('tipBody3').innerText = ca.definition;
  if (ca.source) document.getElementById('tipSrc3').innerText = ca.source;

  const hs = k.high_severity_alerts || {};
  document.getElementById('ovKpiHighSev').innerText = fmtNum(hs.value);
  document.getElementById('ovKpiHighSevSub').innerHTML = `<span class="c-blk">Crit: ${fmtNum(hs.critical)}</span><span class="c-high">High: ${fmtNum(hs.high)}</span>`;
  if (hs.definition) document.getElementById('tipBody4').innerText = hs.definition;
  if (hs.source) document.getElementById('tipSrc4').innerText = hs.source;

  const oi = k.open_incidents || {};
  document.getElementById('ovKpiOpenInc').innerText = fmtNum(oi.value);
  document.getElementById('ovKpiOpenIncSub').innerHTML =
    `<span class="c-pri">Current Queue</span><span>+${fmtNum(oi.created_in_range)} in ${escapeHtml(d.time_range)}</span>`;
  if (oi.definition) document.getElementById('tipBody5').innerText = oi.definition;
  if (oi.source) document.getElementById('tipSrc5').innerText = oi.source;

  const vb = k.verified_ip_blocks || {};
  document.getElementById('ovKpiBlocks').innerText = fmtNum(vb.active_blocked_ips);
  document.getElementById('ovKpiBlocksSub').innerHTML =
    `<span class="c-ok">${fmtNum(vb.verified_actions_in_range)} verified</span><span>(${fmtNum(vb.unique_ips_in_range)} IPs in ${escapeHtml(d.time_range)})</span>`;
  if (vb.definition) document.getElementById('tipBody6').innerText = vb.definition;
  if (vb.source) document.getElementById('tipSrc6').innerText = vb.source;

  renderTrendChart(d);
  renderActionChart(d);
  renderCrsChart(d);
  renderIncidentSection(d);
  renderTopIpsTable(d);
  renderTopTargetsTable(d);
}

function renderTrendChart(d) {
  destroyChart('trend');
  const rows = d.traffic_trends || [];
  const hasAny = rows.some(r => (r.total || 0) > 0);
  const emptyEl = document.getElementById('trendEmpty');
  emptyEl.classList.toggle('show', !hasAny);
  document.getElementById('trendSub').innerText =
    `Bucket: ${d.bucket_interval} • ${currentTrendScale === 'logarithmic' ? 'Logarithmic scale (unstacked)' : 'Linear stacked'} • Click any bar to drill down into Security Events`;

  if (!hasAny || typeof Chart === 'undefined') return;

  const labels = rows.map(r => fmtBucketLabel(r.timestamp, d.time_range));
  const isLog = currentTrendScale === 'logarithmic';
  const mapVal = v => (isLog ? (v > 0 ? v : null) : v);

  const ctx = document.getElementById('trendChartCanvas').getContext('2d');
  charts.trend = new Chart(ctx, {
    type: 'bar',
    data: {
      labels,
      datasets: [
        {
          label: 'ALLOW',
          data: rows.map(r => mapVal(r.ALLOW || 0)),
          backgroundColor: '#2DD4BF',
          borderRadius: 2,
          maxBarThickness: 28,
        },
        {
          label: 'BLOCK',
          data: rows.map(r => mapVal(r.BLOCK || 0)),
          backgroundColor: '#EF4444',
          borderRadius: 2,
          maxBarThickness: 28,
        },
        {
          label: 'ALERT',
          data: rows.map(r => mapVal(r.ALERT || 0)),
          backgroundColor: '#EAB308',
          borderRadius: 2,
          maxBarThickness: 28,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      interaction: { mode: 'index', intersect: false },
      onClick: (_evt, elements) => {
        if (!elements || !elements.length) return;
        const idx = elements[0].index;
        const bucket = rows[idx];
        if (!bucket || !bucket.timestamp) return;
        const ms = BUCKET_MS[d.bucket_interval] || 3600000;
        const endIso = new Date(new Date(bucket.timestamp).getTime() + ms).toISOString();
        openEventExplorerWithFilters({
          from_iso: bucket.timestamp,
          to_iso: endIso,
          range: d.time_range,
          window_label: `${fmtBucketLabel(bucket.timestamp, d.time_range)} (${d.bucket_interval})`,
        });
      },
      onHover: (evt, elements) => {
        if (evt.native && evt.native.target) {
          evt.native.target.style.cursor = elements.length ? 'pointer' : 'default';
        }
      },
      plugins: {
        legend: {
          position: 'top',
          align: 'end',
          labels: { boxWidth: 10, boxHeight: 10, padding: 12, color: '#CBD5E1' },
        },
        tooltip: {
          backgroundColor: '#172437',
          borderColor: '#26364A',
          borderWidth: 1,
          titleColor: '#F1F5F9',
          bodyColor: '#CBD5E1',
          padding: 10,
          callbacks: {
            title: items => {
              const b = rows[items[0].dataIndex];
              return b ? fmtShortTime(b.timestamp) : '';
            },
            label: ctxItem => {
              const b = rows[ctxItem.dataIndex];
              const rawVal = b ? (b[ctxItem.dataset.label] || 0) : 0;
              return ` ${ctxItem.dataset.label}: ${fmtNum(rawVal)} events`;
            },
            footer: items => {
              const b = rows[items[0].dataIndex];
              return b ? `Total: ${fmtNum(b.total)} events  (click to inspect)` : '';
            },
          },
        },
      },
      scales: {
        x: {
          stacked: !isLog,
          grid: { display: false },
          ticks: { maxRotation: 0, autoSkip: true, maxTicksLimit: 10 },
        },
        y: {
          type: isLog ? 'logarithmic' : 'linear',
          stacked: !isLog,
          beginAtZero: !isLog,
          grid: { color: '#1C293B' },
          title: { display: true, text: 'Events', color: '#64748B', font: { size: 10.5 } },
        },
      },
    },
  });
}

function renderActionChart(d) {
  destroyChart('action');
  const dist = d.security_action_distribution || { total: 0, items: [] };
  const items = dist.items || [];
  document.getElementById('actionTotalCenter').innerText = fmtNum(dist.total);

  const colorMap = { ALLOW: '#2DD4BF', BLOCK: '#EF4444', ALERT: '#EAB308' };
  document.getElementById('actionBreakdownList').innerHTML = items.map(it => `
    <div class="stat-row">
      <div class="stat-row-l">
        <span class="stat-swatch" style="background:${colorMap[it.action] || '#64748B'}"></span>
        <span>${escapeHtml(it.action)}</span>
      </div>
      <div class="stat-row-r">
        <span class="stat-cnt">${fmtNum(it.count)}</span>
        <span class="stat-pct">${Number(it.percentage || 0).toFixed(1)}%</span>
      </div>
    </div>
  `).join('');

  if (typeof Chart === 'undefined') return;
  const hasData = (dist.total || 0) > 0;
  const ctx = document.getElementById('actionChartCanvas').getContext('2d');
  charts.action = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels: hasData ? items.map(i => i.action) : ['No Data'],
      datasets: [{
        data: hasData ? items.map(i => i.count) : [1],
        backgroundColor: hasData ? items.map(i => colorMap[i.action] || '#64748B') : ['#1C293B'],
        borderColor: '#111B2B',
        borderWidth: 2,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '68%',
      plugins: {
        legend: { display: false },
        tooltip: {
          enabled: hasData,
          backgroundColor: '#172437',
          borderColor: '#26364A',
          borderWidth: 1,
          callbacks: {
            label: ctxItem => {
              const it = items[ctxItem.dataIndex];
              return ` ${it.action}: ${fmtNum(it.count)} events (${Number(it.percentage).toFixed(2)}%)`;
            },
          },
        },
      },
    },
  });
}

function renderCrsChart(d) {
  destroyChart('crs');
  const crs = d.crs_rule_distribution || { items: [], classified_total: 0, unclassified_enforced_blocks: 0 };
  const items = crs.items || [];
  document.getElementById('crsTitle').innerText = crs.title || 'OWASP CRS Rule Distribution';
  document.getElementById('crsTotalBadge').innerText = `${fmtNum(crs.classified_total || crs.total || 0)} classified`;

  const noteBox = document.getElementById('crsNoteBox');
  if (crs.note && (crs.unclassified_enforced_blocks || 0) > 0) {
    noteBox.style.display = 'block';
    noteBox.innerText = `Transparency Note: ${crs.note}`;
  } else {
    noteBox.style.display = 'none';
  }

  const emptyEl = document.getElementById('crsEmpty');
  emptyEl.classList.toggle('show', items.length === 0);

  const groupClass = g => {
    const s = String(g || '').toLowerCase();
    if (s.includes('exploit')) return 'exploit';
    if (s.includes('blocklist')) return 'blocklist';
    if (s.includes('recon')) return 'recon';
    return '';
  };
  const groupColor = g => {
    const s = String(g || '').toLowerCase();
    if (s.includes('exploit')) return '#F97316';
    if (s.includes('blocklist')) return '#EF4444';
    if (s.includes('recon')) return '#EAB308';
    return '#38BDF8';
  };

  document.getElementById('crsBreakdownList').innerHTML = items.length ? items.map(it => `
    <div class="crs-item" style="cursor:pointer;" onclick="openEventExplorerWithFilters({ range: currentOverviewRange, attack_type: '${escapeHtml(it.category)}' })" title="Click to inspect ${escapeHtml(it.category)} events in Event Explorer">
      <span class="crs-name">${escapeHtml(it.category)}</span>
      <span class="crs-group-pill ${groupClass(it.group)}">${escapeHtml(it.group)}</span>
      <span class="crs-metrics">${fmtNum(it.count)}<span>(${Number(it.percentage).toFixed(1)}%)</span></span>
    </div>
  `).join('') : '';

  if (!items.length || typeof Chart === 'undefined') return;
  const topItems = items.slice(0, 7);
  const ctx = document.getElementById('crsChartCanvas').getContext('2d');
  charts.crs = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: topItems.map(i => i.category),
      datasets: [{
        label: 'Events',
        data: topItems.map(i => i.count),
        backgroundColor: topItems.map(i => groupColor(i.group)),
        borderRadius: 3,
        maxBarThickness: 18,
      }],
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
        tooltip: {
          backgroundColor: '#172437',
          borderColor: '#26364A',
          borderWidth: 1,
          callbacks: {
            label: ctxItem => {
              const it = topItems[ctxItem.dataIndex];
              return ` ${fmtNum(it.count)} events (${Number(it.percentage).toFixed(2)}%) — ${it.group}`;
            },
          },
        },
      },
      scales: {
        x: { beginAtZero: true, grid: { color: '#1C293B' } },
        y: { grid: { display: false }, ticks: { color: '#CBD5E1' } },
      },
    },
  });
}

function renderIncidentSection(d) {
  destroyChart('incStatus');
  const dist = (d.incident_status_distribution || {}).counts || {};
  const vals = [
    dist.NEW || 0,
    dist.INVESTIGATING || 0,
    dist.CONTAINED || 0,
    dist.RESOLVED || 0,
    dist.CLOSED || 0,
    dist.FALSE_POSITIVE || 0,
  ];
  document.getElementById('stNew').innerText = fmtNum(vals[0]);
  document.getElementById('stInv').innerText = fmtNum(vals[1]);
  document.getElementById('stCon').innerText = fmtNum(vals[2]);
  document.getElementById('stRes').innerText = fmtNum(vals[3]);
  document.getElementById('stCls').innerText = fmtNum(vals[4]);
  document.getElementById('stFp').innerText = fmtNum(vals[5]);

  if (typeof Chart !== 'undefined') {
    const ctx = document.getElementById('incStatusChartCanvas').getContext('2d');
    charts.incStatus = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: ['New', 'In Progress', 'Contained', 'Resolved', 'Closed', 'False Pos'],
        datasets: [{
          label: 'Incidents',
          data: vals,
          backgroundColor: ['#EF4444', '#F97316', '#EAB308', '#2DD4BF', '#3B82F6', '#64748B'],
          borderRadius: 3,
          maxBarThickness: 28,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#172437',
            borderColor: '#26364A',
            borderWidth: 1,
            callbacks: { label: c => ` ${fmtNum(c.parsed.y)} incidents` },
          },
        },
        scales: {
          x: { grid: { display: false } },
          y: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: '#1C293B' } },
        },
      },
    });
  }

  const recent = d.recent_incidents || [];
  document.getElementById('ovRecentIncBody').innerHTML = recent.length ? recent.map(i => `
    <tr>
      <td style="white-space:nowrap;">
        <button type="button" class="drill-link mono" onclick="openIncidentDetail('${escapeHtml(i.incident_id)}')" title="${escapeHtml(i.title)}">${escapeHtml(i.incident_id)}</button>
      </td>
      <td><span class="badge ${escapeHtml(i.severity)}">${escapeHtml(i.severity)}</span></td>
      <td><span class="badge ${i.status === 'FALSE_POSITIVE' ? 'fp' : (i.status === 'CLOSED' ? 'closed' : 'neutral')}">${escapeHtml(i.status)}</span></td>
      <td><button type="button" class="drill-link mono" onclick="jumpInvestigate('${escapeHtml(i.source_ip)}')">${escapeHtml(i.source_ip)}</button></td>
      <td class="td-num">${fmtNum(i.event_count)}</td>
      <td style="white-space:nowrap;">
        <button type="button" class="btn sm ai" onclick="analyzeIncidentWithNova('${escapeHtml(i.incident_id)}','${escapeHtml(i.source_ip)}','${escapeHtml(i.severity)}')">NOVA</button>
      </td>
    </tr>
  `).join('') : '<tr><td colspan="6" style="color:var(--text-muted);">No tracked incidents found.</td></tr>';
}

function renderTopIpsTable(d) {
  const ips = d.top_attack_source_ips || [];
  document.getElementById('ovTopIpsBody').innerHTML = ips.length ? ips.map(x => `
    <tr>
      <td>
        <button type="button" class="drill-link mono" onclick="jumpInvestigate('${escapeHtml(x.ip)}')">${escapeHtml(x.ip)}</button>
      </td>
      <td class="td-num"><strong>${fmtNum(x.event_count)}</strong></td>
      <td class="td-num">
        <span style="color:var(--sev-critical);">${fmtNum(x.blocked_count)}</span> /
        <span style="color:var(--sev-medium);">${fmtNum(x.alerted_count)}</span>
      </td>
      <td style="max-inline-size:150px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;" title="${escapeHtml((x.attack_categories || []).join(', '))}">
        ${escapeHtml((x.attack_categories || []).slice(0, 2).join(', ') || 'Enforced / Unclassified')}
      </td>
      <td><span class="badge ${escapeHtml(x.max_severity)}">${escapeHtml(x.max_severity)}</span></td>
      <td style="color:var(--text-muted);white-space:nowrap;">${x.geoip ? escapeHtml(x.geoip) : 'LAN'}</td>
      <td style="white-space:nowrap;">${x.currently_blocked ? '<span class="badge BLOCK">Blocked</span>' : '<span class="badge neutral">Not Blocked</span>'}</td>
    </tr>
  `).join('') : '<tr><td colspan="7" style="color:var(--text-muted);">No attack source IPs in selected window.</td></tr>';
}

function renderTopTargetsTable(d) {
  const targets = d.top_target_websites || [];
  document.getElementById('ovTopTargetsBody').innerHTML = targets.length ? targets.map(t => {
    const blkRate = t.total_requests > 0 ? ((t.blocked_requests / t.total_requests) * 100).toFixed(1) : '0.0';
    return `
      <tr>
        <td>
          <button type="button" class="drill-link mono" onclick="drillDownTarget('${escapeHtml(t.hostname)}')">${escapeHtml(t.hostname)}</button>
        </td>
        <td class="td-num"><strong>${fmtNum(t.total_requests)}</strong></td>
        <td class="td-num" style="color:var(--sev-critical);">${fmtNum(t.blocked_requests)}</td>
        <td class="td-num" style="color:var(--sev-medium);">${fmtNum(t.alerted_requests)}</td>
        <td class="td-num">${blkRate}%</td>
      </tr>
    `;
  }).join('') : '<tr><td colspan="5" style="color:var(--text-muted);">No target hostnames recorded in selected window.</td></tr>';
}

function drillDownTarget(hostname) {
  openEventExplorerWithFilters({
    range: currentOverviewRange,
    domain: hostname,
  });
}

/* =========================================================
 * DEDICATED SYSTEM HEALTH PAGE & SIDEBAR STATUS
 * ========================================================= */
function applyStatusBadge(elId, status) {
  const el = document.getElementById(elId);
  if (!el) return;
  const st = String(status || 'UNKNOWN').toUpperCase();
  el.className = 'badge ' + (['HEALTHY', 'DEGRADED', 'STALE', 'DOWN', 'ACTIVE'].includes(st) ? st : 'neutral');
  el.innerText = st;
}

function fmtLatency(ms) {
  if (ms == null) return 'N/A (historical)';
  return `${fmtNum(ms)} ms`;
}

function updateSidebarHealthBadge(overall, healthyCount, totalCount, restricted) {
  const dot = document.getElementById('overallHealthDot');
  const lbl = document.getElementById('overallHealthLabel');
  const ratio = document.getElementById('overallHealthRatio');
  const st = String(overall || 'DOWN').toUpperCase();

  if (st === 'HEALTHY') { dot.className = 'dot ok'; lbl.innerText = 'Healthy'; }
  else if (st === 'STALE') { dot.className = 'dot warn'; lbl.innerText = 'Log Stale'; }
  else if (st === 'DEGRADED') { dot.className = 'dot warn'; lbl.innerText = 'Degraded'; }
  else { dot.className = 'dot err'; lbl.innerText = 'Down'; }

  ratio.innerText = restricted ? 'Auth' : `${healthyCount}/${totalCount}`;
}

async function fetchHealthState() {
  const pubRes = await fetch('/api/health');
  const pub = await pubRes.json();
  let details = null;
  let restrictedReason = null;

  if (!getApiKey()) {
    restrictedReason = 'no_key';
  } else {
    const detRes = await fetch('/api/health/details', { headers: authHeaders() });
    if (detRes.status === 200) {
      details = await detRes.json();
    } else if (detRes.status === 401 || detRes.status === 403) {
      restrictedReason = `http_${detRes.status}`;
    } else {
      restrictedReason = `http_${detRes.status}`;
    }
  }
  return { pub, details, restrictedReason };
}

async function refreshSidebarHealth() {
  try {
    const { pub, details, restrictedReason } = await fetchHealthState();
    const overall = (details || pub).overall_status || (pub.ok ? 'DEGRADED' : 'DOWN');
    if (details && details.components) {
      const c = details.components;
      const list = [
        c.modsecurity_ingestion?.status,
        c.nginx_ingestion?.status,
        c.elasticsearch?.status,
        c.backend_api?.status,
        c.nova_ai?.status,
      ];
      const okCnt = list.filter(x => x === 'HEALTHY').length;
      updateSidebarHealthBadge(overall, okCnt, 5, false);
    } else {
      updateSidebarHealthBadge(overall, 0, 5, true);
    }
  } catch {
    updateSidebarHealthBadge('DOWN', 0, 5, false);
  }
  await checkNovaHealth();
}

async function loadSystemHealthPage() {
  try {
    const { pub, details, restrictedReason } = await fetchHealthState();
    const src = details || pub;
    const overall = src.overall_status || (src.ok ? 'DEGRADED' : 'DOWN');

    applyStatusBadge('hlOverallBadge', overall);
    document.getElementById('hlCheckedAt').innerText = `Last checked: ${fmtShortTime(src.checked_at)} • Service: ${src.service || 'soc-backend'}`;

    const authBanner = document.getElementById('hlAuthBanner');
    if (!details) {
      authBanner.classList.add('show');
      document.getElementById('hlAuthTitle').innerText =
        restrictedReason === 'http_403'
          ? 'Operator Role Required (HTTP 403)'
          : 'Operator API Key Required for Pipeline Telemetry';
      document.getElementById('hlAuthSub').innerText =
        `Public /api/health reports overall_status=${overall}, elasticsearch_connected=${pub.elasticsearch_connected}. Enter an Operator SOC API Key to unlock detailed ingestion latency, shard allocation, and index metrics.`;

      document.getElementById('hlReasonsList').innerHTML = '<li>Detailed health reasons require Operator authentication (/api/health/details).</li>';
      ['hlModsecBadge','hlNginxBadge','hlBackendBadge','hlNovaBadge'].forEach(id => applyStatusBadge(id, 'LOCKED'));
      applyStatusBadge('hlEsBadge', pub.elasticsearch_connected ? 'ACTIVE' : 'DOWN');
      document.getElementById('hlEsCluster').innerText = pub.elasticsearch_connected ? 'Connected (details restricted)' : 'Offline';
      return;
    }

    authBanner.classList.remove('show');
    const reasons = details.reasons || [];
    document.getElementById('hlReasonsList').innerHTML = reasons.length
      ? reasons.map(r => `<li>${escapeHtml(r)}</li>`).join('')
      : '<li style="color:var(--ok);">All 5 monitored components report HEALTHY with fresh log ingestion.</li>';

    const c = details.components || {};
    const ms = c.modsecurity_ingestion || {};
    applyStatusBadge('hlModsecBadge', ms.status);
    document.getElementById('hlModsecDocs').innerText = fmtNum(ms.doc_count);
    document.getElementById('hlModsecAge').innerText = ms.age_human ? `${ms.age_human} (${fmtNum(ms.age_seconds)}s)` : (ms.data_state || 'No data');
    document.getElementById('hlModsecLast').innerText = fmtShortTime(ms.last_event_at);
    document.getElementById('hlModsecLat').innerText = fmtLatency(ms.ingestion_latency_ms);

    const ng = c.nginx_ingestion || {};
    applyStatusBadge('hlNginxBadge', ng.status);
    document.getElementById('hlNginxAccDocs').innerText = fmtNum(ng.access_docs);
    document.getElementById('hlNginxErrDocs').innerText = fmtNum(ng.error_docs);
    document.getElementById('hlNginxAge').innerText = ng.age_human ? `${ng.age_human} (${fmtNum(ng.age_seconds)}s)` : 'No data';
    document.getElementById('hlNginxLat').innerText = fmtLatency(ng.ingestion_latency_ms);
    const acc = ng.access || {};
    const err = ng.error || {};
    document.getElementById('hlNginxDetail').innerHTML =
      `<strong>Access:</strong> ${escapeHtml(acc.status || '-')} (${acc.age_human || 'no events'}, lat ${fmtLatency(acc.ingestion_latency_ms)}) &nbsp;|&nbsp; ` +
      `<strong>Error/Blocklist:</strong> ${escapeHtml(err.status || '-')} (${err.age_human || 'no events'}, lat ${fmtLatency(err.ingestion_latency_ms)})`;

    const be = c.backend_api || {};
    applyStatusBadge('hlBackendBadge', be.status);
    document.getElementById('hlApiStatus').innerText = be.api_status || '-';
    document.getElementById('hlDetStatus').innerText = be.detection_status || '-';
    document.getElementById('hlDetRules').innerText = `${be.rules_enabled ?? '-'} / ${be.rules_loaded ?? '-'}`;
    document.getElementById('hlDetVer').innerText = `v${be.rules_version ?? '-'}`;
    document.getElementById('hlDetAge').innerText = be.last_run_age_seconds != null ? `${be.last_run_age_seconds}s ago` : '-';
    document.getElementById('hlDetFail').innerText = fmtNum(be.failed_cycles ?? 0);

    const nv = c.nova_ai || {};
    applyStatusBadge('hlNovaBadge', nv.status);
    document.getElementById('hlNovaState').innerText = nv.service_state || '-';
    document.getElementById('hlNovaModel').innerText = nv.model || '-';
    document.getElementById('hlNovaMode').innerText = nv.mode || 'read-only';
    document.getElementById('hlNovaTools').innerText = nv.allowed_tools_count != null ? `${nv.allowed_tools_count} tools` : '-';

    const es = c.elasticsearch || {};
    applyStatusBadge('hlEsBadge', es.status);
    document.getElementById('hlEsCluster').innerText = String(es.cluster_status || 'unknown').toUpperCase();
    document.getElementById('hlEsNodes').innerText = fmtNum(es.nodes);
    document.getElementById('hlEsShards').innerText = `${fmtNum(es.active_shards)} active / ${fmtNum(es.unassigned_shards)} unassigned`;
    const esNote = document.getElementById('hlEsNote');
    if (es.cluster_note) {
      esNote.style.display = 'block';
      esNote.innerText = es.cluster_note;
    } else {
      esNote.style.display = 'none';
    }

    const indexRoles = {
      'filebeat-*': 'Raw & normalized WAF telemetry (ModSecurity, Nginx Access, Nginx Error)',
      'soc-alerts': 'Correlated detection alerts (DET-001..DET-006)',
      'soc-incidents': 'SOC incident lifecycle records',
      'soc-incident-actions': 'Immutable incident triage & response audit trail',
      'soc-response-events': 'Double-verified WAF block/unblock enforcement events',
    };
    const indices = es.indices || {};
    document.getElementById('hlIndicesBody').innerHTML = Object.keys(indices).map(idx => `
      <tr>
        <td class="mono">${escapeHtml(idx)}</td>
        <td style="color:var(--text-muted);">${escapeHtml(indexRoles[idx] || 'SIEM Index')}</td>
        <td class="td-num"><strong>${fmtNum(indices[idx])}</strong></td>
      </tr>
    `).join('') || '<tr><td colspan="3" style="color:var(--text-muted);">No index telemetry available.</td></tr>';

    const okCnt = [ms.status, ng.status, es.status, be.status, nv.status].filter(x => x === 'HEALTHY').length;
    updateSidebarHealthBadge(overall, okCnt, 5, false);
  } catch (err) {
    applyStatusBadge('hlOverallBadge', 'DOWN');
    document.getElementById('hlReasonsList').innerHTML = `<li>Failed to reach SOC Backend /api/health: ${escapeHtml(err.message || err)}</li>`;
  }
}

async function checkNovaHealth() {
  const bDot = document.getElementById('novaBtnDot');
  const dDot = document.getElementById('novaDrawerDot');
  const warn = document.getElementById('novaDegradedWarn');
  if (!getApiKey()) {
    bDot.className = 'dot warn';
    dDot.className = 'dot warn';
    return false;
  }
  try {
    const r = await fetch('/api/nova/health', { headers: authHeaders() });
    const d = await r.json();
    if (d.ok && !d.degraded) {
      bDot.className = 'dot ok';
      dDot.className = 'dot ok';
      warn.style.display = 'none';
      return true;
    }
    const cls = d.status === 'offline' ? 'err' : 'warn';
    bDot.className = 'dot ' + cls;
    dDot.className = 'dot ' + cls;
    warn.style.display = 'block';
    warn.innerText = d.message || 'NOVA is currently degraded or offline. Core SIEM/WAF functions remain unaffected.';
    return false;
  } catch {
    bDot.className = 'dot err';
    dDot.className = 'dot err';
    return false;
  }
}

/* =========================================================
 * OPERATIONS & AUTOMATED RESPONSE (Preserved 100%)
 * ========================================================= */
let cachedIncidents = [];
let activeIncTab = 'OPEN';
let pendingFp = { incId: '', ip: '' };
const OPEN_STATES = new Set(['NEW', 'INVESTIGATING', 'CONTAINED']);
const incDetailState = {
  selectedId: null,
  data: null,
  activeTab: 'overview',
};

function setIncTab(tab, btnEl) {
  activeIncTab = tab;
  document.querySelectorAll('#view-ops .q-tab').forEach(b => b.classList.remove('active'));
  if (btnEl) btnEl.classList.add('active');
  else {
    const match = document.querySelector(`#view-ops .q-tab[data-qtab="${tab}"]`);
    if (match) match.classList.add('active');
  }
  renderIncidentsTable();
}

function buildActionButtons(i) {
  const st = i.status;
  const id = escapeHtml(i.incident_id);
  const ip = escapeHtml(i.source_ip);
  const sev = escapeHtml(i.severity);
  const btns = [
    `<button class="btn sm ghost" type="button" onclick="event.stopPropagation();selectIncidentRow('${id}')">Detail</button>`,
    `<button class="btn sm ai" type="button" onclick="event.stopPropagation();analyzeIncidentWithNova('${id}','${ip}','${sev}')">NOVA</button>`,
  ];
  if (st === 'NEW') {
    btns.push(`<button class="btn sm" type="button" onclick="event.stopPropagation();patchInc('${id}','INVESTIGATING')">Investigate</button>`);
    btns.push(`<button class="btn sm danger" type="button" onclick="event.stopPropagation();blockIp('${id}','${ip}','${sev}')">Block</button>`);
    btns.push(`<button class="btn sm warn" type="button" onclick="event.stopPropagation();openFpModal('${id}','${ip}')">False Pos</button>`);
  } else if (st === 'INVESTIGATING') {
    btns.push(`<button class="btn sm danger" type="button" onclick="event.stopPropagation();blockIp('${id}','${ip}','${sev}')">Block</button>`);
    btns.push(`<button class="btn sm success" type="button" onclick="event.stopPropagation();patchInc('${id}','RESOLVED')">Resolve</button>`);
    btns.push(`<button class="btn sm warn" type="button" onclick="event.stopPropagation();openFpModal('${id}','${ip}')">False Pos</button>`);
  } else if (st === 'CONTAINED') {
    btns.push(`<button class="btn sm success" type="button" onclick="event.stopPropagation();patchInc('${id}','RESOLVED')">Resolve</button>`);
    btns.push(`<button class="btn sm warn" type="button" onclick="event.stopPropagation();openFpModal('${id}','${ip}')">False Pos</button>`);
  } else if (st === 'RESOLVED') {
    btns.push(`<button class="btn sm ghost" type="button" onclick="event.stopPropagation();patchInc('${id}','CLOSED')">Close</button>`);
    btns.push(`<button class="btn sm" type="button" onclick="event.stopPropagation();patchInc('${id}','INVESTIGATING')">Reopen</button>`);
  }
  return btns.join(' ');
}

function renderIncidentsTable() {
  let rows = cachedIncidents;
  if (activeIncTab === 'OPEN') rows = cachedIncidents.filter(i => OPEN_STATES.has(i.status));
  else if (activeIncTab !== 'ALL') rows = cachedIncidents.filter(i => i.status === activeIncTab);

  const emptyMsg = {
    OPEN: 'No open incidents in queue.',
    RESOLVED: 'No resolved incidents.',
    CLOSED: 'No closed incidents.',
    FALSE_POSITIVE: 'No incidents marked as False Positive.',
    ALL: 'No incidents recorded.',
  }[activeIncTab] || 'No incidents found.';

  document.getElementById('incTableBody').innerHTML = rows.length ? rows.map(i => {
    const stBadge = i.status === 'FALSE_POSITIVE'
      ? '<span class="badge fp">FALSE POSITIVE</span>'
      : (i.status === 'CLOSED' ? '<span class="badge closed">CLOSED</span>' : `<span class="badge neutral">${escapeHtml(i.status)}</span>`);
    const selCls = i.incident_id === incDetailState.selectedId ? ' selected' : '';
    return `<tr class="ev-row${selCls}" data-incid="${escapeHtml(i.incident_id)}" onclick="selectIncidentRow('${escapeHtml(i.incident_id)}')">
      <td class="mono" style="white-space:nowrap;color:var(--primary);">${escapeHtml(i.incident_id)}</td>
      <td>${escapeHtml(i.title)}${i.assigned_to ? `<div style="font-size:10.5px;color:var(--accent);margin-block-start:2px;">Analyst: ${escapeHtml(i.assigned_to)}</div>` : ''}${i.notes ? `<div style="font-size:11px;color:var(--text-muted);margin-block-start:2px;">Note: ${escapeHtml(i.notes)}</div>` : ''}</td>
      <td><span class="badge ${escapeHtml(i.severity)}">${escapeHtml(i.severity)}</span></td>
      <td>${stBadge}</td>
      <td style="white-space:nowrap;"><button type="button" class="drill-link mono" onclick="event.stopPropagation();jumpInvestigate('${escapeHtml(i.source_ip)}')">${escapeHtml(i.source_ip)}</button></td>
      <td class="td-num">${fmtNum(i.event_count)}</td>
      <td class="mono" style="font-size:11px;">${escapeHtml(i.response_status || '-')}</td>
      <td style="white-space:nowrap;">${buildActionButtons(i)}</td>
    </tr>`;
  }).join('') : `<tr><td colspan="8" style="color:var(--text-muted);">${emptyMsg}</td></tr>`;
}

async function openIncidentDetail(incidentId) {
  const navBtn = document.querySelector('[data-nav="view-ops"]');
  switchView('ops', 'Operations & Response', 'Respond', navBtn);
  await loadOpsData();
  const match = cachedIncidents.find(x => x.incident_id === incidentId);
  if (match && !OPEN_STATES.has(match.status) && activeIncTab === 'OPEN') {
    setIncTab('ALL', null);
  }
  await selectIncidentRow(incidentId);
}

async function selectIncidentRow(incidentId) {
  incDetailState.selectedId = incidentId;
  document.querySelectorAll('#incTableBody tr.ev-row').forEach(tr => {
    tr.classList.toggle('selected', tr.getAttribute('data-incid') === incidentId);
  });
  document.getElementById('incSplitContainer').classList.add('detail-open');
  document.getElementById('incDetTitle').innerText = 'Loading incident case file...';
  document.getElementById('incDetId').innerText = incidentId;

  try {
    const r = await fetch(`/api/incidents/${encodeURIComponent(incidentId)}/detail`, { headers: authHeaders() });
    const d = await r.json();
    if (!r.ok) throw new Error(d.detail || `HTTP ${r.status}`);
    incDetailState.data = d;
    renderIncidentDetail(d);
  } catch (err) {
    document.getElementById('incDetTitle').innerText = 'Failed to load incident detail';
    document.getElementById('incDetOverviewBody').innerHTML = `<div class="footnote-box">${escapeHtml(err.message || err)}</div>`;
  }
}

function closeIncidentDetail() {
  incDetailState.selectedId = null;
  incDetailState.data = null;
  document.getElementById('incSplitContainer').classList.remove('detail-open');
  document.querySelectorAll('#incTableBody tr.ev-row').forEach(tr => tr.classList.remove('selected'));
}

function fmtDurationSec(sec) {
  if (sec == null) return '-';
  const s = Math.round(Number(sec));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

function renderIncidentDetail(d) {
  const inc = d.incident || {};
  const allowed = d.allowed_transitions || [];
  const alerts = d.related_alerts || [];
  const atk = d.attacker || {};
  const assets = d.affected_assets || {};
  const tl = d.attack_timeline || [];
  const rsps = d.response_history || [];
  const notes = d.investigation_notes || [];
  const actions = d.actions || [];
  const id = escapeHtml(inc.incident_id);
  const ip = escapeHtml(inc.source_ip || '');
  const sev = escapeHtml(inc.severity || 'high');

  document.getElementById('incDetTitle').innerText = inc.title || inc.incident_id;
  document.getElementById('incDetId').innerText = `${inc.incident_id} • Created ${fmtShortTime(inc.created_at)}`;
  document.getElementById('incDetIpBtn').disabled = !inc.source_ip;

  document.getElementById('incDetBadges').innerHTML = `
    <span class="badge ${sev}">${sev}</span>
    <span class="badge ${inc.status === 'FALSE_POSITIVE' ? 'fp' : (inc.status === 'CLOSED' ? 'closed' : (inc.status === 'RESOLVED' ? 'ALLOW' : 'neutral'))}">${escapeHtml(inc.status)}</span>
    <span class="badge neutral num">MTTD ${fmtDurationSec(inc.mttd_seconds)}</span>
    ${inc.mttr_seconds != null ? `<span class="badge neutral num">MTTR ${fmtDurationSec(inc.mttr_seconds)}</span>` : ''}
    ${atk.currently_blocked_on_waf ? '<span class="badge BLOCK">WAF BLOCKED</span>' : '<span class="badge ALLOW">WAF OPEN</span>'}
  `;

  // State-Machine-Compliant Transition Bar + Live Block/Unblock
  const transBtns = [];
  if (allowed.includes('INVESTIGATING')) {
    const lbl = inc.status === 'RESOLVED' ? 'Reopen (Investigating)' : 'Start Investigating';
    transBtns.push(`<button class="btn sm" type="button" onclick="patchInc('${id}','INVESTIGATING')">${lbl}</button>`);
  }
  if (allowed.includes('CONTAINED')) {
    transBtns.push(`<button class="btn sm ghost" type="button" onclick="patchInc('${id}','CONTAINED')">Mark Contained</button>`);
  }
  if (allowed.includes('RESOLVED')) {
    transBtns.push(`<button class="btn sm success" type="button" onclick="transitionIncidentWithCaseData('${id}','RESOLVED')">Resolve Case</button>`);
  }
  if (allowed.includes('CLOSED')) {
    transBtns.push(`<button class="btn sm ghost" type="button" onclick="transitionIncidentWithCaseData('${id}','CLOSED')">Close Case</button>`);
  }
  if (allowed.includes('FALSE_POSITIVE')) {
    transBtns.push(`<button class="btn sm warn" type="button" onclick="openFpModal('${id}','${ip}')">False Positive</button>`);
  }
  if (!allowed.length) {
    transBtns.push(`<span class="badge neutral">Terminal State (${escapeHtml(inc.status)})</span>`);
  }
  if (inc.source_ip) {
    if (atk.currently_blocked_on_waf) {
      transBtns.push(`<button class="btn sm success" style="margin-inline-start:auto;" type="button" onclick="unblockIp('${ip}','${id}')">Unblock IP</button>`);
    } else {
      transBtns.push(`<button class="btn sm danger" style="margin-inline-start:auto;" type="button" onclick="blockIp('${id}','${ip}','${sev}')">Block IP on WAF</button>`);
    }
  }
  document.getElementById('incTransitionBar').innerHTML = transBtns.join(' ');

  document.getElementById('incTabAlrCnt').innerText = `(${alerts.length})`;
  document.getElementById('incTabTlCnt').innerText = `(${tl.length})`;
  document.getElementById('incTabRspCnt').innerText = `(${rsps.length})`;
  document.getElementById('incTabAudCnt').innerText = `(${actions.length})`;

  // TAB 1: Overview, Attacker Info, Affected Assets & Case Workflow Form
  const mitreHtml = (assets.detection_rules || []).map(r => {
    const m = r.mitre_attack;
    return m
      ? `<button type="button" class="mitre-pill clickable" onclick="openDetectionRule('${escapeHtml(r.id)}')" title="Open ${escapeHtml(r.id)} in Detection Engineering">${escapeHtml(r.id)} &bull; ${escapeHtml(m.technique_id)} (${escapeHtml(m.tactic)})</button>`
      : `<button type="button" class="corr-pill" onclick="openDetectionRule('${escapeHtml(r.id)}')" title="Open ${escapeHtml(r.id)} in Detection Engineering">${escapeHtml(r.id)}</button>`;
  }).join(' ');

  const wafRulesHtml = (assets.waf_rule_ids || []).map(rid =>
    `<button type="button" class="corr-pill" onclick="openEventExplorerWithFilters({ range: '30d', rule_id: '${escapeHtml(rid)}' })">${escapeHtml(rid)}</button>`
  ).join('') || '<span style="color:var(--text-dim);">-</span>';

  const urlsHtml = (assets.targeted_urls || []).slice(0, 8).map(u =>
    `<div class="mono" style="font-size:11px;color:var(--text-sec);word-break:break-all;padding-block:2px;border-block-end:1px solid var(--border-subtle);">${escapeHtml(u)}</div>`
  ).join('') || '<div style="font-size:11.5px;color:var(--text-dim);">No URLs recorded.</div>';

  const closingOptions = [
    '',
    'Confirmed Threat Remediated',
    'Contained via WAF Blocklist',
    'False Positive — CRS Tuning Required',
    'Authorized Security Testing',
    'Duplicate Incident',
  ];
  const curReason = inc.closing_reason || '';
  if (curReason && !closingOptions.includes(curReason)) closingOptions.push(curReason);

  document.getElementById('incDetOverviewBody').innerHTML = `
    <div class="ecs-group">
      <div class="ecs-group-title">Attacker Information</div>
      <div class="kv-grid">
        <div class="kv-item">
          <div class="kv-k">Source IP</div>
          <div class="kv-v"><button type="button" class="drill-link mono" onclick="jumpInvestigate('${ip}')">${ip || '-'}</button></div>
        </div>
        <div class="kv-item">
          <div class="kv-k">Live WAF Enforcement</div>
          <div class="kv-v">${atk.currently_blocked_on_waf ? `<span class="badge BLOCK">BLOCKED</span> <span style="font-size:10.5px;color:var(--text-muted);">${escapeHtml(atk.waf_block_info?.expires_at || '')}</span>` : '<span class="badge ALLOW">NOT BLOCKED</span>'}</div>
        </div>
        <div class="kv-item">
          <div class="kv-k">Attack Window</div>
          <div class="kv-v" style="font-size:11px;">${fmtShortTime(atk.first_seen)} &rarr; ${fmtShortTime(atk.last_seen)}</div>
        </div>
        <div class="kv-item">
          <div class="kv-k">Volume &amp; History</div>
          <div class="kv-v" style="font-size:11.5px;">${fmtNum(atk.event_count)} events &bull; ${fmtNum(atk.alert_count)} alerts &bull; ${fmtNum(atk.other_incidents_count)} other cases</div>
        </div>
      </div>
    </div>

    <div class="ecs-group">
      <div class="ecs-group-title">Affected Assets &amp; Detection Coverage</div>
      <div class="footnote-box" style="margin-block-start:0;margin-block-end:6px;">
        <strong>Primary Target:</strong> <button type="button" class="drill-link mono" onclick="openEventExplorerWithFilters({ range: '30d', domain: '${escapeHtml(assets.primary_target || '')}' })">${escapeHtml(assets.primary_target || '-')}</button> &nbsp;|&nbsp;
        <strong>Attack Vectors:</strong> ${escapeHtml((atk.attack_types || []).join(', ') || '-')}<br>
        <strong>WAF CRS Rules:</strong> ${wafRulesHtml}
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:5px;margin-block-end:8px;">${mitreHtml}</div>
      <div style="background:var(--bg-main);border:1px solid var(--border-subtle);border-radius:var(--radius-sm);padding:6px 8px;max-block-size:120px;overflow-y:auto;">
        <div style="font-size:10px;color:var(--text-dim);text-transform:uppercase;margin-block-end:3px;">Targeted URLs (${(assets.targeted_urls || []).length})</div>
        ${urlsHtml}
      </div>
    </div>

    <div class="triage-form">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-block-end:8px;">
        <span class="ecs-group-title" style="margin:0;">Case Assignment, Resolution &amp; Closing</span>
        <span style="font-size:10.5px;color:var(--text-dim);">State Machine Enforced</span>
      </div>
      <div class="triage-grid">
        <div class="triage-field">
          <label for="incEditAssignee">Assigned Analyst</label>
          <input id="incEditAssignee" type="text" value="${escapeHtml(inc.assigned_to || '')}" placeholder="e.g. soc-lead"/>
        </div>
        <div class="triage-field">
          <label for="incEditSeverity">Severity</label>
          <select id="incEditSeverity">
            ${['critical', 'high', 'medium', 'low'].map(s => `<option value="${s}" ${inc.severity === s ? 'selected' : ''}>${s.toUpperCase()}</option>`).join('')}
          </select>
        </div>
      </div>
      <div class="triage-field" style="margin-block-end:8px;">
        <label for="incEditClosingReason">Closing Reason</label>
        <select id="incEditClosingReason">
          ${closingOptions.map(opt => `<option value="${escapeHtml(opt)}" ${curReason === opt ? 'selected' : ''}>${opt || '— Select closing reason —'}</option>`).join('')}
        </select>
      </div>
      <div class="triage-field" style="margin-block-end:8px;">
        <label for="incEditResolution">Resolution Summary</label>
        <textarea id="incEditResolution" rows="2" placeholder="Document root cause, containment action, and verification outcome...">${escapeHtml(inc.resolution || '')}</textarea>
      </div>
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
        <span style="font-size:11px;color:var(--text-muted);">${inc.closed_at ? `Closed ${fmtShortTime(inc.closed_at)} by ${escapeHtml(inc.closed_by || '-')}` : `Valid next: ${allowed.join(', ') || 'Terminal'}`}</span>
        <button class="btn sm" type="button" id="incSaveCaseBtn" onclick="saveIncidentCaseDetails()">Save Case Details</button>
      </div>
    </div>
  `;

  // TAB 2: Related Alerts (drill-down -> Alert Management)
  document.getElementById('incDetAlertsBody').innerHTML = alerts.length ? alerts.map(a => `
    <div class="corr-card">
      <div class="corr-card-head">
        <button type="button" class="drill-link mono" onclick="openAlertInManagement('${escapeHtml(a.alert_id)}')">${escapeHtml(a.alert_id)}</button>
        <div style="display:flex;gap:5px;align-items:center;">
          <span class="badge ${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span>
          <span class="badge neutral">${escapeHtml(a.status || 'OPEN')}</span>
          ${a.acknowledged ? '<span class="ack-tag">&#10003; ACK</span>' : ''}
        </div>
      </div>
      <div style="font-size:12px;color:var(--text-sec);"><span class="mono" style="color:var(--accent);">${escapeHtml(a.rule_id)}</span> ${escapeHtml(a.rule_name || '')}</div>
      <div style="font-size:11px;color:var(--text-muted);margin-block:3px 6px;">${fmtShortTime(a['@timestamp'])} &bull; ${fmtNum(a.event_count)} events &bull; Assignee: ${escapeHtml(a.assigned_to || 'Unassigned')}</div>
      <button class="btn sm ghost" type="button" onclick="openAlertInManagement('${escapeHtml(a.alert_id)}')">Open in Alert Management &rarr;</button>
    </div>
  `).join('') : '<div class="footnote-box" style="margin-block-start:0;">No correlated alerts found for this incident.</div>';

  // TAB 3: Attack Timeline (drill-down -> Event Explorer)
  document.getElementById('incDetTimelineBody').innerHTML = tl.length ? `
    <div style="font-size:11.5px;color:var(--text-muted);margin-block-end:8px;">
      Chronological attack progression resolved from <strong>${tl.length}</strong> evidence event(s) in <span class="mono">filebeat-*</span>.
    </div>
    <div class="table-wrapper compact" tabindex="0" role="region" aria-label="Incident Attack Timeline">
      <table>
        <thead><tr><th>Timestamp</th><th>Action</th><th>HTTP</th><th>URL Path</th><th>Rule</th><th></th></tr></thead>
        <tbody>
          ${tl.map(e => `
            <tr>
              <td class="num" style="white-space:nowrap;font-size:11px;">${fmtShortTime(e.timestamp)}</td>
              <td><span class="badge ${escapeHtml(e.waf_action || 'neutral')}">${escapeHtml(e.waf_action || '-')}</span></td>
              <td class="mono" style="white-space:nowrap;font-size:11px;">${escapeHtml(e.method || '-')} ${e.status_code || '-'}</td>
              <td class="mono" style="max-inline-size:165px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(e.url_path || '/')}">${escapeHtml(e.url_path || '/')}</td>
              <td class="mono" style="font-size:11px;">${escapeHtml(e.rule_id || '-')}</td>
              <td><button class="btn sm ghost" type="button" onclick="openEventByIdInExplorer('${escapeHtml(e.event_id)}','${escapeHtml(e.source_ip || '')}')">Inspect</button></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  ` : '<div class="footnote-box" style="margin-block-start:0;">No evidence_event_ids resolved in filebeat-*.</div>';

  // TAB 4: Response History & Block/Unblock Verification
  document.getElementById('incDetResponsesBody').innerHTML = rsps.length ? rsps.map(r => {
    const stCls = r.status === 'VERIFIED' ? 'ALLOW' : (r.status === 'FAILED' || r.status === 'ROLLED_BACK' ? 'BLOCK' : 'medium');
    const actCls = r.action === 'block' ? 'BLOCK' : 'ALLOW';
    return `
      <div class="corr-card">
        <div class="corr-card-head">
          <span class="mono" style="font-size:11.5px;color:var(--primary);font-weight:700;">${escapeHtml(r.response_id)}</span>
          <div style="display:flex;gap:5px;flex-wrap:wrap;">
            <span class="badge ${actCls}">${escapeHtml(r.action)}</span>
            <span class="badge ${stCls}">${escapeHtml(r.status)}</span>
            <span class="badge neutral">${r.scope === 'incident' ? 'This Case' : 'Same IP'}</span>
          </div>
        </div>
        <div style="font-size:11.5px;color:var(--text-sec);margin-block:3px;">${escapeHtml(r.verification_detail || r.reason || '-')}</div>
        <div style="font-size:11px;color:var(--text-muted);">
          ${fmtShortTime(r['@timestamp'])} &bull; Actor: <span class="mono">${escapeHtml(r.requested_by || '-')}</span> &bull;
          WAF Blocklist Present: <strong>${r.waf_blocklist_present ? 'true' : 'false'}</strong>
          ${r.ttl_minutes ? ` &bull; TTL: ${r.ttl_minutes}m` : ''}
          ${r.incident_id && r.scope !== 'incident' ? ` &bull; Case: <span class="mono">${escapeHtml(r.incident_id)}</span>` : ''}
        </div>
        ${r.error_message ? `<div style="font-size:11px;color:var(--sev-critical);margin-block-start:3px;">Error: ${escapeHtml(r.error_message)}</div>` : ''}
      </div>
    `;
  }).join('') : '<div class="footnote-box" style="margin-block-start:0;">No WAF block/unblock response records found for this incident or source IP.</div>';

  // TAB 5: Investigation Notes + Full Immutable Audit Trail
  document.getElementById('incDetAuditBody').innerHTML = `
    <div class="triage-form" style="margin-block-start:0;">
      <div class="ecs-group-title" style="margin-block-end:6px;">Add Timestamped Investigation Note</div>
      <div style="display:flex;gap:6px;">
        <input id="incNewNoteInput" type="text" style="flex:1;" placeholder="Record forensic findings, verification notes, or escalation handoff..." onkeydown="if(event.key==='Enter') submitIncidentNote()"/>
        <button class="btn sm" type="button" id="incAddNoteBtn" onclick="submitIncidentNote()">Add Note</button>
      </div>
    </div>

    <div class="ecs-group">
      <div class="ecs-group-title">Investigation Notes (${notes.length})</div>
      ${notes.length ? notes.slice().reverse().map(n => `
        <div class="corr-card">
          <div style="display:flex;justify-content:space-between;font-size:11px;color:var(--text-muted);margin-block-end:3px;">
            <strong class="mono" style="color:var(--accent);">${escapeHtml(n.author)}</strong>
            <span class="num">${fmtShortTime(n.timestamp)}</span>
          </div>
          <div style="font-size:12px;color:var(--text-main);">${escapeHtml(n.content)}</div>
        </div>
      `).join('') : '<div class="footnote-box" style="margin-block-start:0;">No investigation notes recorded yet.</div>'}
    </div>

    <div class="ecs-group">
      <div class="ecs-group-title">Immutable Audit Trail (${actions.length})</div>
      <div class="table-wrapper compact" tabindex="0" role="region" aria-label="Incident Audit Log">
        <table>
          <thead><tr><th>Timestamp</th><th>Action</th><th>Actor</th><th>Transition</th><th>Details</th></tr></thead>
          <tbody>
            ${actions.map(a => `
              <tr>
                <td class="num" style="white-space:nowrap;font-size:11px;">${fmtShortTime(a['@timestamp'])}</td>
                <td class="mono" style="font-size:11px;"><strong>${escapeHtml(a.action_type)}</strong></td>
                <td class="mono" style="font-size:11px;">${escapeHtml(a.actor)}</td>
                <td style="white-space:nowrap;font-size:11px;">${escapeHtml(a.previous_value || '-')} &rarr; ${escapeHtml(a.new_value || '-')}</td>
                <td style="font-size:11.5px;color:var(--text-sec);">${escapeHtml(a.details || '')}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

async function saveIncidentCaseDetails() {
  const id = incDetailState.selectedId;
  if (!id) return;
  const btn = document.getElementById('incSaveCaseBtn');
  btn.disabled = true;
  try {
    const payload = {
      assigned_to: document.getElementById('incEditAssignee').value.trim(),
      severity: document.getElementById('incEditSeverity').value,
      closing_reason: document.getElementById('incEditClosingReason').value,
      resolution: document.getElementById('incEditResolution').value.trim(),
    };
    const r = await fetch(`/api/incidents/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: authHeaders(),
      body: JSON.stringify(payload),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { showToast(`Save rejected (HTTP ${r.status}): ${d.detail || 'Operator key required'}`, 'err'); return; }
    showToast(`Saved case metadata for ${id} (recorded in Audit Trail).`, 'ok');
    await loadOpsData();
    await selectIncidentRow(id);
  } finally {
    btn.disabled = false;
  }
}

async function transitionIncidentWithCaseData(id, nextStatus) {
  const payload = { status: nextStatus };
  const resEl = document.getElementById('incEditResolution');
  const crEl = document.getElementById('incEditClosingReason');
  if (resEl && resEl.value.trim()) payload.resolution = resEl.value.trim();
  if (crEl && crEl.value) payload.closing_reason = crEl.value;
  const r = await fetch(`/api/incidents/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: authHeaders(),
    body: JSON.stringify(payload),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) { showToast(`Transition rejected: ${d.detail || r.status}`, 'err'); return; }
  showToast(`Incident ${id} transitioned to ${nextStatus}.`, 'ok');
  await loadOpsData();
  if (incDetailState.selectedId === id) await selectIncidentRow(id);
}

async function submitIncidentNote() {
  const id = incDetailState.selectedId;
  const inp = document.getElementById('incNewNoteInput');
  const txt = (inp.value || '').trim();
  if (!id || txt.length < 2) return;
  const btn = document.getElementById('incAddNoteBtn');
  btn.disabled = true;
  try {
    const r = await fetch(`/api/incidents/${encodeURIComponent(id)}/notes`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ content: txt }),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { showToast(`Add note rejected (HTTP ${r.status}): ${d.detail || 'Operator key required'}`, 'err'); return; }
    inp.value = '';
    showToast(`Added investigation note to ${id}.`, 'ok');
    await loadOpsData();
    await selectIncidentRow(id);
  } finally {
    btn.disabled = false;
  }
}

const INC_TABS = [
  { key: 'overview', btn: 'incTabBtnOverview', panel: 'incPanelOverview' },
  { key: 'alerts', btn: 'incTabBtnAlerts', panel: 'incPanelAlerts' },
  { key: 'timeline', btn: 'incTabBtnTimeline', panel: 'incPanelTimeline' },
  { key: 'responses', btn: 'incTabBtnResponses', panel: 'incPanelResponses' },
  { key: 'audit', btn: 'incTabBtnAudit', panel: 'incPanelAudit' },
];

function selectIncDetailTab(key) {
  incDetailState.activeTab = key;
  for (const t of INC_TABS) {
    const isSel = t.key === key;
    const btn = document.getElementById(t.btn);
    const panel = document.getElementById(t.panel);
    btn.setAttribute('aria-selected', isSel ? 'true' : 'false');
    if (isSel) {
      panel.removeAttribute('hidden');
      panel.setAttribute('tabindex', '0');
    } else {
      panel.setAttribute('hidden', 'until-found');
      panel.removeAttribute('tabindex');
    }
  }
}

function handleIncTabKeydown(e) {
  const keys = INC_TABS.map(t => t.key);
  const idx = keys.indexOf(incDetailState.activeTab);
  if (idx < 0) return;
  let next = -1;
  if (e.key === 'ArrowRight') next = (idx + 1) % keys.length;
  else if (e.key === 'ArrowLeft') next = (idx - 1 + keys.length) % keys.length;
  else if (e.key === 'Home') next = 0;
  else if (e.key === 'End') next = keys.length - 1;
  if (next >= 0) {
    e.preventDefault();
    selectIncDetailTab(keys[next]);
    document.getElementById(INC_TABS[next].btn).focus();
  }
}

for (const t of INC_TABS) {
  const p = document.getElementById(t.panel);
  if (p) p.addEventListener('beforematch', () => selectIncDetailTab(t.key));
}

function drillIncDetailIp() {
  const ip = incDetailState.data?.incident?.source_ip;
  if (ip) jumpInvestigate(ip);
}

function analyzeSelectedIncidentWithNova() {
  const inc = incDetailState.data?.incident;
  if (inc) analyzeIncidentWithNova(inc.incident_id, inc.source_ip || '', inc.severity || 'high');
}

async function loadOpsData() {
  if (!getApiKey()) return;
  const r = await fetch('/api/incidents?limit=200', { headers: authHeaders() });
  if (r.status === 401) { openKeyModal(); return; }
  const d = await r.json();
  cachedIncidents = d.incidents || [];

  const openCnt = cachedIncidents.filter(i => OPEN_STATES.has(i.status)).length;
  const resCnt = cachedIncidents.filter(i => i.status === 'RESOLVED').length;
  const closedCnt = cachedIncidents.filter(i => i.status === 'CLOSED').length;
  const fpCnt = cachedIncidents.filter(i => i.status === 'FALSE_POSITIVE').length;

  document.getElementById('kpiTotalInc').innerText = fmtNum(cachedIncidents.length);
  document.getElementById('kpiOpenInc').innerText = fmtNum(openCnt);
  document.getElementById('kpiCritInc').innerText = fmtNum(cachedIncidents.filter(i => i.severity === 'critical' && OPEN_STATES.has(i.status)).length);

  document.getElementById('cntOpen').innerText = fmtNum(openCnt);
  document.getElementById('cntRes').innerText = fmtNum(resCnt);
  document.getElementById('cntClosed').innerText = fmtNum(closedCnt);
  document.getElementById('cntFp').innerText = fmtNum(fpCnt);
  document.getElementById('cntAll').innerText = fmtNum(cachedIncidents.length);

  renderIncidentsTable();

  const br = await fetch('/api/responses/blocked-ips', { headers: authHeaders() });
  const bd = await br.json();
  const blks = bd.blocked_ips || [];
  document.getElementById('kpiBlocked').innerText = fmtNum(blks.length);
  document.getElementById('blkTableBody').innerHTML = blks.length ? blks.map(x => `<tr>
    <td class="mono"><strong>${escapeHtml(x.ip)}</strong></td>
    <td class="mono">${escapeHtml(x.incident_id)}</td>
    <td>${escapeHtml(x.reason || '')}</td>
    <td class="num">${x.expires_at === 'never' ? '<span class="badge PERM">Permanent</span>' : escapeHtml(x.expires_at)}</td>
    <td><button class="btn sm success" type="button" onclick="unblockIp('${escapeHtml(x.ip)}','${escapeHtml(x.incident_id)}')">Unblock</button></td>
  </tr>`).join('') : '<tr><td colspan="5" style="color:var(--text-muted);">No IPs currently enforced in SOC WAF blocklist.</td></tr>';
}

function openFpModal(incId, ip) {
  pendingFp = { incId, ip };
  document.getElementById('fpInc').innerText = incId;
  document.getElementById('fpIp').innerText = ip;
  document.getElementById('fpReasonInput').value = '';
  document.getElementById('fpModal').showModal();
}
function setFpReason(txt) { document.getElementById('fpReasonInput').value = txt; }

async function confirmFalsePositive() {
  const btn = document.getElementById('fpSubmitBtn');
  const notes = document.getElementById('fpReasonInput').value.trim() || 'Marked as False Positive by SOC Operator';
  btn.disabled = true;
  try {
    const r = await fetch(`/api/incidents/${pendingFp.incId}`, {
      method: 'PATCH',
      headers: authHeaders(),
      body: JSON.stringify({ status: 'FALSE_POSITIVE', notes, closing_reason: 'False Positive — CRS Tuning Required' }),
    });
    document.getElementById('fpModal').close();
    if (!r.ok) { const e = await r.json(); showToast('Failed to mark False Positive: ' + (e.detail || r.status), 'err'); }
    else { showToast(`Marked ${pendingFp.incId} as False Positive (logged in Audit Trail).`, 'ok'); }
    await loadOpsData();
    if (incDetailState.selectedId === pendingFp.incId) await selectIncidentRow(pendingFp.incId);
  } finally {
    btn.disabled = false;
  }
}

async function showAudit(incId) {
  const r = await fetch(`/api/incidents/${encodeURIComponent(incId)}/actions`, { headers: authHeaders() });
  const d = await r.json();
  document.getElementById('auditModalTitle').innerText = `Incident Audit Trail — ${incId}`;
  document.getElementById('auditModalBody').innerHTML = (d.actions || []).map(a => `<tr>
    <td class="num">${escapeHtml(a['@timestamp'])}</td>
    <td><strong>${escapeHtml(a.action_type)}</strong></td>
    <td class="mono">${escapeHtml(a.actor)}</td>
    <td>${escapeHtml(a.previous_value || '-')} &rarr; ${escapeHtml(a.new_value || '-')}</td>
    <td>${escapeHtml(a.details || '')}</td>
  </tr>`).join('') || '<tr><td colspan="5" style="color:var(--text-muted);">No audit entries found.</td></tr>';
  document.getElementById('auditModal').showModal();
}

async function patchInc(id, status) {
  const r = await fetch(`/api/incidents/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: authHeaders(),
    body: JSON.stringify({ status }),
  });
  if (!r.ok) { const e = await r.json(); showToast('Update failed: ' + (e.detail || r.status), 'err'); }
  else { showToast(`Incident ${id} updated to ${status}.`, 'ok'); }
  await loadOpsData();
  if (incDetailState.selectedId === id) await selectIncidentRow(id);
}

let pendingBlock = { incId: '', ip: '', sev: '', ttl: 15 };

function selectTtl(minutes, btn) {
  pendingBlock.ttl = minutes;
  document.querySelectorAll('#ttlGrid .ttl-opt').forEach(b => b.classList.remove('selected'));
  btn.classList.add('selected');
  document.getElementById('permNote').style.display = minutes === 0 ? 'block' : 'none';
}

function blockIp(incId, ip, sev) {
  pendingBlock = { incId, ip, sev, ttl: 15 };
  document.getElementById('bmIp').innerText = ip;
  document.getElementById('bmInc').innerText = incId || 'MANUAL';
  document.getElementById('bmSev').innerText = (sev || 'HIGH').toUpperCase();
  document.getElementById('bmReason').value = incId ? `Manual SOC block for ${incId}` : `Manual SOC block for ${ip}`;
  const defaultBtn = document.querySelector('#ttlGrid .ttl-opt[data-ttl="15"]');
  if (defaultBtn) selectTtl(15, defaultBtn);
  document.getElementById('blockModal').showModal();
}

function blockCurrentIp() {
  const ip = document.getElementById('invIpInput').value.trim();
  if (!ip) return;
  blockIp('MANUAL-IP', ip, 'high');
}

async function confirmBlockIp() {
  const btn = document.getElementById('bmSubmitBtn');
  const reason = document.getElementById('bmReason').value.trim() || `Manual SOC block for ${pendingBlock.ip}`;
  btn.disabled = true;
  btn.innerText = 'Executing & Verifying...';
  try {
    const r = await fetch('/api/responses/block', {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({
        incident_id: pendingBlock.incId || 'MANUAL-IP',
        source_ip: pendingBlock.ip,
        waf_target: '192.168.26.152',
        reason,
        severity: pendingBlock.sev || 'high',
        ttl_minutes: pendingBlock.ttl,
        idempotency_key: `ui-blk-${pendingBlock.incId || pendingBlock.ip}-${Date.now()}`,
      }),
    });
    const d = await r.json();
    document.getElementById('blockModal').close();
    if (!r.ok) showToast('Block failed: ' + (d.detail || r.status), 'err');
    else {
      const ttlTxt = pendingBlock.ttl === 0 ? 'Permanent' : `${pendingBlock.ttl}m`;
      showToast(`Blocked ${pendingBlock.ip} (${ttlTxt}) — Status: ${d.response.status}`, 'ok');
    }
    if (currentView === 'ops') {
      await loadOpsData();
      if (incDetailState.selectedId) await selectIncidentRow(incDetailState.selectedId);
    }
    if (currentView === 'inv') investigateIp();
    if (currentView === 'overview') loadOverviewData();
  } catch {
    document.getElementById('blockModal').close();
    showToast('Connection error contacting SOC Backend.', 'err');
  } finally {
    btn.disabled = false;
    btn.innerText = 'Confirm Block';
  }
}

async function unblockIp(ip, incId) {
  if (!confirm(`Confirm UNBLOCK of IP ${ip} from WAF blocklist?`)) return;
  const r = await fetch('/api/responses/unblock', {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify({
      incident_id: incId && incId !== 'MANUAL' ? incId : null,
      source_ip: ip,
      waf_target: '192.168.26.152',
      reason: 'Manual unblock from ORBIT SIEM',
      idempotency_key: `ui-unblk-${ip}-${Date.now()}`,
    }),
  });
  const d = await r.json();
  if (!r.ok) showToast('Unblock failed: ' + (d.detail || r.status), 'err');
  else showToast(`Unblocked ${ip} — Status: ${d.response.status}`, 'ok');
  await loadOpsData();
  if (incDetailState.selectedId) await selectIncidentRow(incDetailState.selectedId);
}

async function runDetectionNow() {
  const r = await fetch('/api/detections/run?lookback_minutes=10', { method: 'POST', headers: authHeaders() });
  const d = await r.json();
  showToast(`Detection scan complete: ${d.triggered || 0} alert(s) evaluated.`, 'ok');
  loadOpsData();
}

/* =========================================================
 * IP INVESTIGATION (Preserved & Styled)
 * ========================================================= */
function jumpInvestigate(ip) {
  document.getElementById('invIpInput').value = ip;
  const invBtn = document.querySelector('[data-nav="view-inv"]');
  switchView('inv', 'IP Investigation', 'Investigate', invBtn);
  investigateIp();
}

async function investigateIp() {
  if (!getApiKey()) { openKeyModal(); return; }
  const ip = document.getElementById('invIpInput').value.trim();
  if (!ip) return;
  const r = await fetch(`/api/investigations/ip/${encodeURIComponent(ip)}?limit=100`, { headers: authHeaders() });
  if (!r.ok) { const e = await r.json().catch(() => ({})); showToast('IP investigation error: ' + (e.detail || r.status), 'err'); return; }
  const d = await r.json();
  document.getElementById('invSummary').innerHTML = `
    <div class="inv-summary-grid">
      <div class="kv-item">
        <div class="kv-k">Source IP</div>
        <div class="kv-v mono">${escapeHtml(d.ip)}</div>
      </div>
      <div class="kv-item">
        <div class="kv-k">WAF Enforcement</div>
        <div class="kv-v">${d.currently_blocked_on_waf ? '<span class="badge BLOCK">BLOCKED ON WAF</span>' : '<span class="badge ALLOW">NOT BLOCKED</span>'}</div>
      </div>
      <div class="kv-item">
        <div class="kv-k">Events / Alerts / Incidents</div>
        <div class="kv-v num">${fmtNum(d.total_events)} / ${fmtNum(d.total_alerts)} / ${fmtNum((d.incidents || []).length)}</div>
      </div>
      <div class="kv-item">
        <div class="kv-k">Last Seen</div>
        <div class="kv-v" style="font-size:11.5px;">${fmtShortTime(d.last_seen)}</div>
      </div>
    </div>
    <div class="footnote-box">
      <strong>First Seen:</strong> ${fmtShortTime(d.first_seen)} &nbsp;|&nbsp;
      <strong>Attack Types:</strong> ${escapeHtml((d.attack_types || []).join(', ') || 'None')} &nbsp;|&nbsp;
      <strong>Matched Rules:</strong> <span class="mono">${escapeHtml((d.matched_rules || []).join(', ') || '-')}</span>
    </div>
  `;
  const timeline = (d.timeline || []).slice().reverse();
  document.getElementById('invTimelineBody').innerHTML = timeline.length ? timeline.map(e => `<tr>
    <td class="num" style="white-space:nowrap;">${fmtShortTime(e.timestamp)}</td>
    <td class="mono" style="font-size:11px;">${escapeHtml(e.dataset || '-')}</td>
    <td class="mono">${escapeHtml(e.method || '-')}</td>
    <td class="mono" style="max-inline-size:320px;word-break:break-all;">${escapeHtml(e.url || '/')}</td>
    <td class="td-num">${e.status_code || '-'}</td>
    <td><span class="badge ${escapeHtml(e.waf_action)}">${escapeHtml(e.waf_action || '-')}</span></td>
    <td>${escapeHtml(e.attack_type || '-')}</td>
    <td class="mono">${escapeHtml(e.rule_id || '-')}</td>
  </tr>`).join('') : '<tr><td colspan="8" style="color:var(--text-muted);">No events found for this IP.</td></tr>';
}

/* =========================================================
 * CONTEXTUAL NOVA INVESTIGATION DRAWER (Preserved 100%)
 * ========================================================= */
function openNovaDrawer() {
  const dr = document.getElementById('novaDrawer');
  dr.classList.add('open');
  const btn = document.getElementById('novaToggleBtn');
  btn.classList.add('active');
  btn.setAttribute('aria-expanded', 'true');
  checkNovaHealth();
  loadNovaConversations();
}
function closeNovaDrawer() {
  const dr = document.getElementById('novaDrawer');
  dr.classList.remove('open');
  const btn = document.getElementById('novaToggleBtn');
  btn.classList.remove('active');
  btn.setAttribute('aria-expanded', 'false');
}
function toggleNovaDrawer() {
  const dr = document.getElementById('novaDrawer');
  if (dr.classList.contains('open')) closeNovaDrawer(); else openNovaDrawer();
}
function toggleNovaWidth() { document.getElementById('novaDrawer').classList.toggle('wide'); }
function toggleNovaHistory() {
  document.getElementById('novaHistoryPanel').classList.toggle('open');
  loadNovaConversations();
}
function setNovaContext(label) {
  document.getElementById('novaCtxText').innerText = label;
  document.getElementById('novaCtxBar').classList.add('show');
}
function clearNovaContext() {
  document.getElementById('novaCtxBar').classList.remove('show');
  document.getElementById('novaCtxText').innerText = '';
}

function analyzeIncidentWithNova(incId, ip, sev) {
  if (!getApiKey()) { openKeyModal(); return; }
  openNovaDrawer();
  setNovaContext(`Incident: ${incId} • IP: ${ip} (${(sev || '').toUpperCase()})`);
  startNewChat(false);
  sendQuickPrompt(`Phân tích sự cố ${incId} (IP nguồn ${ip}, mức ${sev}): tóm tắt chuỗi tấn công theo thời gian, các mã luật OWASP CRS liên quan, ánh xạ kỹ thuật ATT&CK nếu phù hợp, đánh giá rủi ro thực tế và khuyến nghị bước xử lý cho SOC Operator.`);
}

function analyzeCurrentIpWithNova() {
  if (!getApiKey()) { openKeyModal(); return; }
  const ip = document.getElementById('invIpInput').value.trim();
  if (!ip) return;
  openNovaDrawer();
  setNovaContext(`IP Investigation: ${ip}`);
  startNewChat(false);
  sendQuickPrompt(`Điều tra toàn diện địa chỉ IP ${ip}: phân loại các vector tấn công đã thực hiện, URL mục tiêu, trạng thái chặn hiện tại trên WAF và đề xuất biện pháp xử lý phù hợp.`);
}

function triggerNovaShiftBriefing() {
  if (!getApiKey()) { openKeyModal(); return; }
  openNovaDrawer();
  setNovaContext('AI Shift Briefing — Tổng hợp chiến dịch tấn công');
  startNewChat(false);
  sendQuickPrompt('Thực hiện tổng hợp nhanh tình hình ca trực SOC hiện tại: gom nhóm các cảnh báo và sự cố đang mở theo mức ưu tiên, chỉ rõ nguồn tấn công nổi bật nhất, trạng thái chặn WAF và 3 việc SOC Operator nên xử lý trước.');
}

async function loadNovaConversations() {
  if (!getApiKey()) return;
  try {
    const r = await fetch('/api/nova/conversations', { headers: authHeaders() });
    const d = await r.json();
    document.getElementById('convList').innerHTML = (d.conversations || []).map(c => `
      <div class="conv-item ${c.id === currentConvId ? 'active' : ''}" onclick="openConv('${escapeHtml(c.id)}')">
        <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(c.title)}</span>
        <span onclick="delConv(event,'${escapeHtml(c.id)}')" style="color:var(--text-muted);padding:0 4px;">&times;</span>
      </div>`).join('') || '<div style="font-size:11.5px;color:var(--text-dim);padding:4px;">No conversation history yet.</div>';
  } catch { /* silent isolated fallback */ }
}

function startNewChat(resetCtx = true) {
  currentConvId = null;
  if (resetCtx) clearNovaContext();
  document.getElementById('chatMessages').innerHTML = `<div class="msg assistant">Xin chào! Tôi là <strong>NOVA</strong>, trợ lý điều tra an ninh tích hợp trong <strong>ORBIT SIEM</strong>. Bạn muốn phân tích sự cố hay địa chỉ IP nào?</div>`;
  loadNovaConversations();
}

async function openConv(id) {
  currentConvId = id;
  document.getElementById('novaHistoryPanel').classList.remove('open');
  const r = await fetch(`/api/nova/conversations/${encodeURIComponent(id)}`, { headers: authHeaders() });
  const d = await r.json();
  const box = document.getElementById('chatMessages');
  box.innerHTML = '';
  if (d.conversation && d.conversation.messages) {
    for (const m of d.conversation.messages) appendMsg(m.role, m.content, m.tool_activities, false);
  }
  loadNovaConversations();
}

async function delConv(e, id) {
  e.stopPropagation();
  await fetch(`/api/nova/conversations/${encodeURIComponent(id)}`, { method: 'DELETE', headers: authHeaders() });
  if (currentConvId === id) startNewChat(); else loadNovaConversations();
}

function sendQuickPrompt(text) {
  document.getElementById('novaInput').value = text;
  sendNovaMsg();
}

async function sendNovaMsg() {
  if (!getApiKey()) { openKeyModal(); return; }
  const inp = document.getElementById('novaInput');
  const txt = inp.value.trim();
  if (!txt) return;
  inp.value = '';
  appendMsg('user', txt, [], false);
  const btn = document.getElementById('novaSendBtn');
  btn.disabled = true; btn.innerText = '...';
  try {
    const r = await fetch('/api/nova/chat', {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ message: txt, conversation_id: currentConvId }),
    });
    const d = await r.json();
    if (d.conversation_id) currentConvId = d.conversation_id;
    appendMsg('assistant', d.reply || 'No response.', d.tool_activities || [], Boolean(d.degraded));
    loadNovaConversations();
  } catch {
    appendMsg('assistant', 'Cannot connect to NOVA service. Core WAF/SOC functions continue normally.', [], true);
  } finally {
    btn.disabled = false; btn.innerText = 'Send';
  }
}

function appendMsg(role, content, tools, isDegraded) {
  const box = document.getElementById('chatMessages');
  const div = document.createElement('div');
  div.className = `msg ${role}` + (isDegraded ? ' degraded' : '');
  let html = '';
  if (tools && tools.length) {
    html += '<div class="tool-chips">' + tools.map(t => `<span class="tool-chip">${escapeHtml(t.tool_name)} (${t.duration_ms}ms)</span>`).join('') + '</div>';
  }
  html += renderMarkdown(content);
  div.innerHTML = html;
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
}

function renderMarkdown(md) {
  let text = escapeHtml(md);
  const lines = text.split('\n');
  let out = [], inTable = false;
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i].trim();
    if (l.startsWith('|') && l.endsWith('|')) {
      const cells = l.slice(1, -1).split('|').map(c => c.trim());
      if (cells.every(c => /^[-:]+$/.test(c))) continue;
      if (!inTable) { out.push('<table><thead><tr>' + cells.map(c => `<th>${c}</th>`).join('') + '</tr></thead><tbody>'); inTable = true; }
      else { out.push('<tr>' + cells.map(c => `<td>${c}</td>`).join('') + '</tr>'); }
    } else {
      if (inTable) { out.push('</tbody></table>'); inTable = false; }
      out.push(l);
    }
  }
  if (inTable) out.push('</tbody></table>');
  let res = out.join('\n');
  res = res.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  res = res.replace(/`([^`]+)`/g, '<code>$1</code>');
  res = res.replace(/\n/g, '<br>');
  return res;
}

/* =========================================================
 * NATIVE EVENT EXPLORER (Backend Paginated GET /api/events)
 * ========================================================= */
const evState = {
  range: '24h',
  from_iso: '',
  to_iso: '',
  window_label: '',
  source_ip: '',
  status_code: '',
  rule_id: '',
  action: '',
  dataset: 'canonical',
  domain: '',
  attack_type: '',
  q: '',
  sort: 'desc',
  page: 1,
  page_size: 25,
  total: 0,
  maxPages: 1,
  selectedEventId: null,
  detailData: null,
  activeDetailTab: 'parsed',
  rowAlertsIndex: {},
};

function setEventsBanner(show, tone, title, sub, actionsHtml = '') {
  const el = document.getElementById('evStateBanner');
  el.className = 'state-banner' + (show ? ' show' : '') + (tone ? ' ' + tone : '');
  document.getElementById('evBannerTitle').innerText = title || '';
  document.getElementById('evBannerSub').innerText = sub || '';
  document.getElementById('evBannerActions').innerHTML = actionsHtml;
}

function syncEventInputsFromState() {
  document.getElementById('evSearchInput').value = evState.q || '';
  document.getElementById('evActionFilter').value = evState.action || '';
  document.getElementById('evDatasetFilter').value = evState.dataset || 'canonical';
  document.getElementById('evSortFilter').value = evState.sort || 'desc';
  document.getElementById('evIpFilter').value = evState.source_ip || '';
  document.getElementById('evStatusFilter').value = evState.status_code || '';
  document.getElementById('evRuleFilter').value = evState.rule_id || '';
  document.getElementById('evDomainFilter').value = evState.domain || '';
  document.getElementById('evPageSize').value = String(evState.page_size);
  document.querySelectorAll('[data-ev-range]').forEach(b => {
    const isCustom = Boolean(evState.from_iso || evState.to_iso);
    b.classList.toggle('active', !isCustom && b.getAttribute('data-ev-range') === evState.range);
  });
}

function setEventsRange(range) {
  evState.range = range;
  evState.from_iso = '';
  evState.to_iso = '';
  evState.window_label = '';
  evState.page = 1;
  syncEventInputsFromState();
  loadEventsData();
}

function applyEventFilters() {
  evState.q = document.getElementById('evSearchInput').value.trim();
  evState.action = document.getElementById('evActionFilter').value;
  evState.dataset = document.getElementById('evDatasetFilter').value || 'canonical';
  evState.sort = document.getElementById('evSortFilter').value || 'desc';
  evState.source_ip = document.getElementById('evIpFilter').value.trim();
  evState.status_code = document.getElementById('evStatusFilter').value.trim();
  evState.rule_id = document.getElementById('evRuleFilter').value.trim();
  evState.domain = document.getElementById('evDomainFilter').value.trim();
  evState.page = 1;
  loadEventsData();
}

function resetEventFilters() {
  evState.from_iso = '';
  evState.to_iso = '';
  evState.window_label = '';
  evState.source_ip = '';
  evState.status_code = '';
  evState.rule_id = '';
  evState.action = '';
  evState.dataset = 'canonical';
  evState.domain = '';
  evState.attack_type = '';
  evState.q = '';
  evState.sort = 'desc';
  evState.page = 1;
  syncEventInputsFromState();
  closeEventDetail();
  loadEventsData();
}

function clearSingleEventFilter(key) {
  if (key === 'window') {
    evState.from_iso = '';
    evState.to_iso = '';
    evState.window_label = '';
  } else {
    evState[key] = '';
  }
  evState.page = 1;
  syncEventInputsFromState();
  loadEventsData();
}

function quickFilterEventAction(act) {
  evState.action = evState.action === act ? '' : act;
  evState.page = 1;
  syncEventInputsFromState();
  loadEventsData();
}

function openEventExplorerWithFilters(opts = {}) {
  evState.range = opts.range || currentOverviewRange || '24h';
  evState.from_iso = opts.from_iso || '';
  evState.to_iso = opts.to_iso || '';
  evState.window_label = opts.window_label || '';
  evState.source_ip = opts.source_ip || '';
  evState.status_code = opts.status_code ? String(opts.status_code) : '';
  evState.rule_id = opts.rule_id || '';
  evState.action = opts.action || '';
  evState.dataset = opts.dataset || 'canonical';
  evState.domain = opts.domain || '';
  evState.attack_type = opts.attack_type || '';
  evState.q = opts.q || '';
  evState.sort = opts.sort || 'desc';
  evState.page = 1;
  syncEventInputsFromState();
  closeEventDetail();
  const navBtn = document.querySelector('[data-nav="view-events"]');
  switchView('events', 'Event Explorer', 'Monitor', navBtn);
}

function openKibanaEventsFromExplorer() {
  const kqlParts = [];
  if (evState.domain) kqlParts.push(`destination.domain:"${evState.domain}"`);
  if (evState.source_ip) kqlParts.push(`source.ip:"${evState.source_ip}"`);
  if (evState.rule_id) kqlParts.push(`waf.rule_id:"${evState.rule_id}"`);
  if (evState.action) kqlParts.push(`waf.action:"${evState.action}"`);
  if (evState.status_code) kqlParts.push(`http.response.status_code:${evState.status_code}`);
  const fromIso = evState.from_iso || RANGE_TO_KIBANA[evState.range] || 'now-24h';
  const toIso = evState.to_iso || 'now';
  const label = kqlParts.length ? `Kibana: ${kqlParts.join(' & ')}` : (evState.window_label ? `Kibana: ${evState.window_label}` : 'Kibana 2. Security Events');
  drillDownSecurityEvents({ fromIso, toIso, kql: kqlParts.join(' and '), label });
}

function changeEventPageSize(val) {
  evState.page_size = Math.min(100, Math.max(10, parseInt(val, 10) || 25));
  evState.page = 1;
  loadEventsData();
}

function goEventPage(p) {
  const target = Math.max(1, Math.min(evState.maxPages, p));
  if (target === evState.page) return;
  evState.page = target;
  loadEventsData();
}

function renderEventChipsAndFacets(d) {
  const chips = [];
  if (evState.from_iso || evState.to_iso) {
    chips.push({ k: 'window', lbl: `Window: ${evState.window_label || (fmtShortTime(evState.from_iso) + ' → ' + fmtShortTime(evState.to_iso))}` });
  }
  if (evState.source_ip) chips.push({ k: 'source_ip', lbl: `IP: ${evState.source_ip}` });
  if (evState.status_code) chips.push({ k: 'status_code', lbl: `HTTP: ${evState.status_code}` });
  if (evState.rule_id) chips.push({ k: 'rule_id', lbl: `Rule: ${evState.rule_id}` });
  if (evState.action) chips.push({ k: 'action', lbl: `Action: ${evState.action}` });
  if (evState.domain) chips.push({ k: 'domain', lbl: `Domain: ${evState.domain}` });
  if (evState.attack_type) chips.push({ k: 'attack_type', lbl: `Attack: ${evState.attack_type}` });
  if (evState.q) chips.push({ k: 'q', lbl: `Search: "${evState.q}"` });

  document.getElementById('evActiveChips').innerHTML = chips.length
    ? chips.map(c => `<span class="ev-chip"><span>${escapeHtml(c.lbl)}</span><button type="button" onclick="clearSingleEventFilter('${c.k}')" aria-label="Remove ${escapeHtml(c.lbl)}">&times;</button></span>`).join('')
    : `<span style="font-size:11px;color:var(--text-dim);">Stream: ${escapeHtml(evState.dataset)} &bull; Range: ${escapeHtml(evState.range)}</span>`;

  const actions = (d && d.facets && d.facets.actions) || { ALLOW: 0, BLOCK: 0, ALERT: 0 };
  document.getElementById('evFacetPills').innerHTML = `
    <span class="num" style="font-size:11.5px;color:var(--text-muted);" id="evTotalSummary">${fmtNum(d ? d.total : 0)} total</span>
    <button type="button" class="ev-facet-btn ${evState.action === 'BLOCK' ? 'active' : ''}" onclick="quickFilterEventAction('BLOCK')">BLOCK: ${fmtNum(actions.BLOCK)}</button>
    <button type="button" class="ev-facet-btn ${evState.action === 'ALERT' ? 'active' : ''}" onclick="quickFilterEventAction('ALERT')">ALERT: ${fmtNum(actions.ALERT)}</button>
    <button type="button" class="ev-facet-btn ${evState.action === 'ALLOW' ? 'active' : ''}" onclick="quickFilterEventAction('ALLOW')">ALLOW: ${fmtNum(actions.ALLOW)}</button>
  `;
}

async function loadEventsData() {
  const btn = document.getElementById('evRefreshBtn');
  if (!getApiKey()) {
    setEventsBanner(
      true,
      'warn',
      'SOC API Key Required for Event Explorer',
      'Configure a Viewer or Operator SOC API Key to search paginated Elasticsearch security events via /api/events.',
      `<button class="btn sm" type="button" onclick="openKeyModal()">Configure API Key</button>
       <button class="btn sm ghost" type="button" onclick="openKibanaEventsFromExplorer()">Open Kibana Events</button>`
    );
    document.getElementById('evTableBody').innerHTML = '<tr><td colspan="8" style="color:var(--text-muted);">Authentication required.</td></tr>';
    return;
  }

  btn.disabled = true;
  const qs = new URLSearchParams();
  qs.set('range', evState.range);
  if (evState.from_iso) qs.set('from_iso', evState.from_iso);
  if (evState.to_iso) qs.set('to_iso', evState.to_iso);
  if (evState.source_ip) qs.set('source_ip', evState.source_ip);
  if (evState.status_code) qs.set('status_code', evState.status_code);
  if (evState.rule_id) qs.set('rule_id', evState.rule_id);
  if (evState.action) qs.set('action', evState.action);
  if (evState.dataset) qs.set('dataset', evState.dataset);
  if (evState.domain) qs.set('domain', evState.domain);
  if (evState.attack_type) qs.set('attack_type', evState.attack_type);
  if (evState.q) qs.set('q', evState.q);
  qs.set('sort', evState.sort);
  qs.set('page', String(evState.page));
  qs.set('page_size', String(evState.page_size));

  try {
    const r = await fetch(`/api/events?${qs.toString()}`, { headers: authHeaders() });
    if (r.status === 401 || r.status === 403) {
      setEventsBanner(true, 'err', `Authentication Rejected (HTTP ${r.status})`, 'Update your SOC API Key to query Event Explorer.', `<button class="btn sm" type="button" onclick="openKeyModal()">Update API Key</button>`);
      return;
    }
    const d = await r.json();
    if (!r.ok) {
      throw new Error(d.detail || `HTTP ${r.status}`);
    }

    evState.total = d.total || 0;
    evState.maxPages = d.max_navigable_pages || 1;
    evState.rowAlertsIndex = {};
    renderEventChipsAndFacets(d);

    const rows = d.events || [];
    if (evState.total === 0) {
      setEventsBanner(
        true,
        'warn',
        'No Matching Security Events',
        'Elasticsearch returned 0 events for the active time range and filter combination.',
        evState.range !== '30d' && !evState.from_iso
          ? `<button class="btn sm ghost" type="button" onclick="setEventsRange('30d')">Try 30d Window</button>
             <button class="btn sm ghost" type="button" onclick="resetEventFilters()">Reset Filters</button>`
          : `<button class="btn sm ghost" type="button" onclick="resetEventFilters()">Reset Filters</button>`
      );
    } else {
      setEventsBanner(false, '', '', '', '');
    }

    document.getElementById('evTableBody').innerHTML = rows.length ? rows.map(ev => {
      for (const a of (ev.linked_alerts || [])) {
        if (a.alert_id) evState.rowAlertsIndex[a.alert_id] = a;
      }
      const corrHtml = [
        ...(ev.linked_alerts || []).slice(0, 2).map(a =>
          `<button type="button" class="corr-pill alr" onclick="event.stopPropagation();openAlertQuickModal('${escapeHtml(a.alert_id)}')" title="${escapeHtml(a.rule_name || a.rule_id)}">${escapeHtml(a.rule_id || a.alert_id)}</button>`
        ),
        ...(ev.linked_incidents || []).slice(0, 2).map(inc =>
          `<button type="button" class="corr-pill inc" onclick="event.stopPropagation();openIncidentDetail('${escapeHtml(inc.incident_id)}')" title="${escapeHtml(inc.title || inc.incident_id)}">${escapeHtml(inc.incident_id)}</button>`
        ),
      ].join('') || '<span style="color:var(--text-dim);font-size:11px;">-</span>';

      const selectedCls = ev.event_id === evState.selectedEventId ? ' selected' : '';
      const hostPrefix = ev.destination_domain ? `<span style="color:var(--text-muted);">${escapeHtml(ev.destination_domain)}</span>` : '';
      return `
        <tr class="ev-row${selectedCls}" data-eid="${escapeHtml(ev.event_id)}" onclick="selectEventRow('${escapeHtml(ev.event_id)}')">
          <td class="num" style="white-space:nowrap;font-size:11.5px;">${fmtShortTime(ev.timestamp)}</td>
          <td><span class="badge ${escapeHtml(ev.waf_action || 'neutral')}">${escapeHtml(ev.waf_action || '-')}</span></td>
          <td><span class="badge ${escapeHtml(ev.waf_severity || 'INFO')}">${escapeHtml(ev.waf_severity || 'INFO')}</span></td>
          <td style="white-space:nowrap;">
            ${ev.source_ip ? `<button type="button" class="drill-link mono" onclick="event.stopPropagation();jumpInvestigate('${escapeHtml(ev.source_ip)}')">${escapeHtml(ev.source_ip)}</button>` : '-'}
          </td>
          <td class="mono" style="white-space:nowrap;font-size:11.5px;">${escapeHtml(ev.method || '-')} <strong>${ev.status_code || '-'}</strong></td>
          <td class="ev-url-cell mono" title="${escapeHtml((ev.destination_domain || '') + (ev.url_path || '/'))}">${hostPrefix}${hostPrefix ? ' ' : ''}${escapeHtml(ev.url_path || '/')}</td>
          <td style="max-inline-size:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml((ev.rule_id || '') + ' — ' + (ev.attack_type || ''))}">
            <span class="mono" style="color:var(--primary);">${escapeHtml(ev.rule_id || '-')}</span>
            <span style="color:var(--text-muted);margin-inline-start:4px;">${escapeHtml(ev.attack_type || '')}</span>
          </td>
          <td style="white-space:nowrap;">${corrHtml}</td>
        </tr>
      `;
    }).join('') : '<tr><td colspan="8" style="color:var(--text-muted);">No events match the current query.</td></tr>';

    const startIdx = evState.total > 0 ? ((d.page - 1) * d.page_size) + 1 : 0;
    const endIdx = evState.total > 0 ? Math.min(d.page * d.page_size, evState.total) : 0;
    document.getElementById('evPagInfo').innerText = `Showing ${fmtNum(startIdx)}–${fmtNum(endIdx)} of ${fmtNum(evState.total)} events`;
    document.getElementById('evPageNum').innerText = `${d.page} / ${d.max_navigable_pages}`;
    document.getElementById('evFirstBtn').disabled = !d.has_prev;
    document.getElementById('evPrevBtn').disabled = !d.has_prev;
    document.getElementById('evNextBtn').disabled = !d.has_next;
    document.getElementById('evLastBtn').disabled = !d.has_next;
  } catch (err) {
    setEventsBanner(
      true,
      'err',
      'Event Explorer Query Error',
      `${err.message || err}`,
      `<button class="btn sm ghost" type="button" onclick="resetEventFilters()">Reset Filters</button>`
    );
  } finally {
    btn.disabled = false;
  }
}

async function selectEventRow(eventId) {
  evState.selectedEventId = eventId;
  document.querySelectorAll('#evTableBody tr.ev-row').forEach(tr => {
    tr.classList.toggle('selected', tr.getAttribute('data-eid') === eventId);
  });
  document.getElementById('evSplitContainer').classList.add('detail-open');
  document.getElementById('evDetTitle').innerText = 'Loading event details...';
  document.getElementById('evDetId').innerText = eventId;

  try {
    const r = await fetch(`/api/events/${encodeURIComponent(eventId)}`, { headers: authHeaders() });
    const d = await r.json();
    if (!r.ok) throw new Error(d.detail || `HTTP ${r.status}`);
    evState.detailData = d;
    for (const a of (d.linked_alerts || [])) {
      if (a.alert_id) evState.rowAlertsIndex[a.alert_id] = a;
    }
    renderEventDetail(d);
  } catch (err) {
    document.getElementById('evDetTitle').innerText = 'Failed to load event detail';
    document.getElementById('evParsedBody').innerHTML = `<div class="footnote-box">${escapeHtml(err.message || err)}</div>`;
  }
}

function closeEventDetail() {
  evState.selectedEventId = null;
  evState.detailData = null;
  document.getElementById('evSplitContainer').classList.remove('detail-open');
  document.querySelectorAll('#evTableBody tr.ev-row').forEach(tr => tr.classList.remove('selected'));
}

function syntaxHighlightJson(obj) {
  const raw = JSON.stringify(obj, null, 2);
  const esc = escapeHtml(raw);
  return esc.replace(/(&quot;(?:\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\&]|&(?!quot;))*&quot;(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g, match => {
    if (/^&quot;/.test(match)) {
      if (/:$/.test(match)) return `<span class="jk">${match}</span>`;
      return `<span class="js">${match}</span>`;
    }
    if (/true|false/.test(match)) return `<span class="jb">${match}</span>`;
    if (/null/.test(match)) return `<span class="jnull">${match}</span>`;
    return `<span class="jn">${match}</span>`;
  });
}

function renderParsedEcsGroups() {
  const d = evState.detailData;
  if (!d) return;
  const q = (document.getElementById('evEcsFieldSearch').value || '').trim().toLowerCase();
  const groups = d.parsed_ecs || [];
  const html = groups.map(g => {
    const rows = (g.fields || []).filter(f => {
      if (!q) return true;
      const valStr = Array.isArray(f.value) ? f.value.join(', ') : String(f.value);
      return f.field.toLowerCase().includes(q) || valStr.toLowerCase().includes(q);
    });
    if (!rows.length) return '';
    return `
      <div class="ecs-group">
        <div class="ecs-group-title">${escapeHtml(g.group)}</div>
        <table class="ecs-kv-table">
          <tbody>
            ${rows.map(f => {
              let vHtml;
              if (f.field === 'source.ip') {
                vHtml = `<button type="button" class="drill-link mono" onclick="jumpInvestigate('${escapeHtml(f.value)}')">${escapeHtml(f.value)}</button>`;
              } else if (f.field === 'waf.rule_id' && f.value !== '-') {
                vHtml = `<button type="button" class="drill-link mono" onclick="openEventExplorerWithFilters({ range: evState.range, rule_id: '${escapeHtml(f.value)}' })">${escapeHtml(f.value)}</button>`;
              } else if (f.field === 'destination.domain') {
                vHtml = `<button type="button" class="drill-link mono" onclick="openEventExplorerWithFilters({ range: evState.range, domain: '${escapeHtml(f.value)}' })">${escapeHtml(f.value)}</button>`;
              } else if (Array.isArray(f.value)) {
                vHtml = escapeHtml(f.value.join(', '));
              } else {
                vHtml = escapeHtml(String(f.value));
              }
              return `<tr><td class="ecs-k">${escapeHtml(f.field)}</td><td class="ecs-v">${vHtml}</td></tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>
    `;
  }).join('');
  document.getElementById('evParsedBody').innerHTML = html || '<div style="color:var(--text-muted);font-size:12px;">No matching ECS fields.</div>';
}

function renderEventDetail(d) {
  const ev = d.event || {};
  document.getElementById('evDetTitle').innerText = `${ev.method || 'EVENT'} ${ev.url_path || '/'} (${ev.status_code || '-'})`;
  document.getElementById('evDetId').innerText = `${ev.event_id} • ${fmtShortTime(ev.timestamp)}`;
  document.getElementById('evDetIpBtn').disabled = !ev.source_ip;

  document.getElementById('evDetBadges').innerHTML = `
    <span class="badge ${escapeHtml(ev.waf_action || 'neutral')}">${escapeHtml(ev.waf_action || '-')}</span>
    <span class="badge ${escapeHtml(ev.waf_severity || 'INFO')}">${escapeHtml(ev.waf_severity || 'INFO')}</span>
    <span class="badge neutral">${escapeHtml(ev.dataset || '-')}</span>
    ${ev.ingestion_latency_ms != null ? `<span class="badge neutral num">ingest ${fmtNum(ev.ingestion_latency_ms)}ms</span>` : ''}
  `;

  document.getElementById('evEcsFieldSearch').value = '';
  renderParsedEcsGroups();
  document.getElementById('evRawLogPre').textContent = d.raw_log || '(No raw message stored on this document)';
  document.getElementById('evJsonPre').innerHTML = syntaxHighlightJson(d.raw_json || {});

  const alerts = d.linked_alerts || [];
  const incs = d.linked_incidents || [];
  const comps = d.companion_events || [];
  const totalCorr = alerts.length + incs.length;
  document.getElementById('evTabCorrCnt').innerText = totalCorr ? `(${totalCorr})` : '';

  let corrHtml = '';
  corrHtml += `<div class="ecs-group"><div class="ecs-group-title">Linked Alerts (${alerts.length})</div>`;
  corrHtml += alerts.length ? alerts.map(a => `
    <div class="corr-card">
      <div class="corr-card-head">
        <button type="button" class="drill-link mono" onclick="openAlertInManagement('${escapeHtml(a.alert_id)}')">${escapeHtml(a.alert_id)}</button>
        <div style="display:flex;gap:5px;">
          <span class="badge ${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span>
          <span class="badge neutral">${escapeHtml(a.rule_id)}</span>
        </div>
      </div>
      <div style="font-size:12px;color:var(--text-sec);">${escapeHtml(a.rule_name || '')}</div>
      <div style="font-size:11px;color:var(--text-muted);margin-block:3px 6px;">${escapeHtml(a.description || '')}</div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;">
        <button class="btn sm ghost" type="button" onclick="openAlertInManagement('${escapeHtml(a.alert_id)}')">Open in Alert Management</button>
        <button class="btn sm ghost" type="button" onclick="openAlertQuickModal('${escapeHtml(a.alert_id)}')">Quick Preview</button>
      </div>
    </div>
  `).join('') : '<div class="footnote-box" style="margin-block-start:0;">No correlated SOC alerts reference this exact event ID in evidence_event_ids.</div>';
  corrHtml += '</div>';

  corrHtml += `<div class="ecs-group"><div class="ecs-group-title">Linked Incidents (${incs.length})</div>`;
  corrHtml += incs.length ? incs.map(inc => `
    <div class="corr-card">
      <div class="corr-card-head">
        <button type="button" class="drill-link mono" onclick="openIncidentDetail('${escapeHtml(inc.incident_id)}')">${escapeHtml(inc.incident_id)}</button>
        <div style="display:flex;gap:5px;">
          <span class="badge ${escapeHtml(inc.severity)}">${escapeHtml(inc.severity)}</span>
          <span class="badge neutral">${escapeHtml(inc.status)}</span>
        </div>
      </div>
      <div style="font-size:12px;color:var(--text-sec);margin-block-end:6px;">${escapeHtml(inc.title || '')}</div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;">
        <button class="btn sm" type="button" onclick="openIncidentDetail('${escapeHtml(inc.incident_id)}')">Open Incident Detail</button>
        <button class="btn sm ghost" type="button" onclick="showAudit('${escapeHtml(inc.incident_id)}')">Audit Trail</button>
        <button class="btn sm ai" type="button" onclick="analyzeIncidentWithNova('${escapeHtml(inc.incident_id)}','${escapeHtml(inc.source_ip)}','${escapeHtml(inc.severity)}')">Ask NOVA</button>
      </div>
    </div>
  `).join('') : '<div class="footnote-box" style="margin-block-start:0;">No SOC incident linked directly to this event ID.</div>';
  corrHtml += '</div>';

  corrHtml += `<div class="ecs-group"><div class="ecs-group-title">Same-Transaction Companion Streams (${comps.length})</div>`;
  corrHtml += comps.length ? comps.map(c => `
    <div class="corr-card">
      <div class="corr-card-head">
        <button type="button" class="drill-link mono" onclick="selectEventRow('${escapeHtml(c.event_id)}')">${escapeHtml(c.dataset || c.event_id)}</button>
        <span class="badge ${escapeHtml(c.waf_action || 'neutral')}">${escapeHtml(c.waf_action || '-')}</span>
      </div>
      <div style="font-size:11px;color:var(--text-muted);">Rule: <span class="mono">${escapeHtml(c.rule_id || '-')}</span> &bull; HTTP ${c.status_code || '-'} &bull; ${fmtShortTime(c.timestamp)}</div>
    </div>
  `).join('') : '<div class="footnote-box" style="margin-block-start:0;">No companion multi-stream documents share this transaction.id.</div>';
  corrHtml += '</div>';

  document.getElementById('evCorrBody').innerHTML = corrHtml;
}

const EV_TABS = [
  { key: 'parsed', btn: 'evTabBtnParsed', panel: 'evPanelParsed' },
  { key: 'raw', btn: 'evTabBtnRaw', panel: 'evPanelRaw' },
  { key: 'json', btn: 'evTabBtnJson', panel: 'evPanelJson' },
  { key: 'corr', btn: 'evTabBtnCorr', panel: 'evPanelCorr' },
];

function selectEvDetailTab(key) {
  evState.activeDetailTab = key;
  for (const t of EV_TABS) {
    const isSel = t.key === key;
    const btn = document.getElementById(t.btn);
    const panel = document.getElementById(t.panel);
    btn.setAttribute('aria-selected', isSel ? 'true' : 'false');
    if (isSel) {
      panel.removeAttribute('hidden');
      panel.setAttribute('tabindex', '0');
    } else {
      panel.setAttribute('hidden', 'until-found');
      panel.removeAttribute('tabindex');
    }
  }
}

function handleEvTabKeydown(e) {
  const keys = EV_TABS.map(t => t.key);
  const idx = keys.indexOf(evState.activeDetailTab);
  if (idx < 0) return;
  let next = -1;
  if (e.key === 'ArrowRight') next = (idx + 1) % keys.length;
  else if (e.key === 'ArrowLeft') next = (idx - 1 + keys.length) % keys.length;
  else if (e.key === 'Home') next = 0;
  else if (e.key === 'End') next = keys.length - 1;
  if (next >= 0) {
    e.preventDefault();
    selectEvDetailTab(keys[next]);
    document.getElementById(EV_TABS[next].btn).focus();
  }
}

for (const t of EV_TABS) {
  const p = document.getElementById(t.panel);
  if (p) p.addEventListener('beforematch', () => selectEvDetailTab(t.key));
}

function toggleRawWrap() {
  document.getElementById('evRawLogPre').classList.toggle('wrap');
}

async function copyTextValue(kind) {
  if (!evState.detailData) return;
  const txt = kind === 'raw'
    ? (evState.detailData.raw_log || '')
    : JSON.stringify(evState.detailData.raw_json || {}, null, 2);
  try {
    await navigator.clipboard.writeText(txt);
    showToast(kind === 'raw' ? 'Copied raw log to clipboard.' : 'Copied event JSON to clipboard.', 'ok');
  } catch {
    showToast('Clipboard permission unavailable in this browser context.', 'err');
  }
}

function drillDetailIp() {
  const ip = evState.detailData?.event?.source_ip;
  if (ip) jumpInvestigate(ip);
}

function analyzeCurrentEventWithNova() {
  if (!getApiKey()) { openKeyModal(); return; }
  const ev = evState.detailData?.event;
  if (!ev) return;
  openNovaDrawer();
  setNovaContext(`Event: ${ev.event_id} • IP: ${ev.source_ip || '-'} • Rule: ${ev.rule_id || '-'}`);
  startNewChat(false);
  sendQuickPrompt(`Phân tích sự kiện WAF ${ev.event_id} (dataset ${ev.dataset}, IP nguồn ${ev.source_ip}, mục tiêu ${ev.destination_domain || '-'}, URL ${ev.url_path}, HTTP ${ev.status_code}, action ${ev.waf_action}, rule ${ev.rule_id}, phân loại ${ev.attack_type}): đánh giá bản chất payload, kiểm tra xem có liên quan sự cố hay chuỗi tấn công rộng hơn từ IP này không và khuyến nghị bước xác minh tiếp theo.`);
}

function openAlertQuickModal(alertId) {
  const a = evState.rowAlertsIndex[alertId];
  if (!a) {
    showToast(`Alert ${alertId} metadata not cached; refresh events list.`, 'err');
    return;
  }
  document.getElementById('alertQuickTitle').innerText = `Correlated Alert — ${a.alert_id}`;
  document.getElementById('alertQuickBody').innerHTML = `
    <div class="modal-meta">
      <div><div class="meta-k">Alert ID</div><div class="meta-v">${escapeHtml(a.alert_id)}</div></div>
      <div><div class="meta-k">Detection Rule</div><div class="meta-v">${escapeHtml(a.rule_id)} — ${escapeHtml(a.rule_name || '')}</div></div>
      <div><div class="meta-k">Severity / Confidence</div><div class="meta-v"><span class="badge ${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span> ${a.confidence ?? '-'}%</div></div>
      <div><div class="meta-k">Alert Status</div><div class="meta-v">${escapeHtml(a.status || 'OPEN')}</div></div>
      <div><div class="meta-k">Source IP</div><div class="meta-v"><button type="button" class="drill-link mono" onclick="document.getElementById('alertQuickModal').close();jumpInvestigate('${escapeHtml(a.source_ip)}')">${escapeHtml(a.source_ip || '-')}</button></div></div>
      <div><div class="meta-k">Linked Incident</div><div class="meta-v">${a.incident_id ? `<button type="button" class="drill-link mono" onclick="document.getElementById('alertQuickModal').close();showAudit('${escapeHtml(a.incident_id)}')">${escapeHtml(a.incident_id)}</button>` : 'Unlinked'}</div></div>
    </div>
    <div class="footnote-box" style="margin-block-start:0;margin-block-end:12px;">
      <strong>Description:</strong> ${escapeHtml(a.description || '-')}<br>
      <strong>Timestamp:</strong> ${fmtShortTime(a.timestamp)} &nbsp;|&nbsp;
      <strong>Events:</strong> ${fmtNum(a.event_count)} &nbsp;|&nbsp;
      <strong>WAF Rules:</strong> <span class="mono">${escapeHtml((a.waf_rule_ids || []).join(', ') || '-')}</span>
    </div>
    <div class="dialog-actions">
      <button class="btn sm" type="button" onclick="document.getElementById('alertQuickModal').close();openAlertInManagement('${escapeHtml(a.alert_id)}')">Open in Alert Management &rarr;</button>
      ${a.source_ip ? `<button class="btn sm ghost" type="button" onclick="document.getElementById('alertQuickModal').close();jumpInvestigate('${escapeHtml(a.source_ip)}')">Investigate IP</button>` : ''}
      ${a.incident_id ? `<button class="btn sm ghost" type="button" onclick="document.getElementById('alertQuickModal').close();showAudit('${escapeHtml(a.incident_id)}')">Incident Audit</button>` : ''}
      <button class="btn sm ai" type="button" onclick="document.getElementById('alertQuickModal').close();openNovaDrawer();setNovaContext('Alert: ${escapeHtml(a.alert_id)} (${escapeHtml(a.rule_id)})');startNewChat(false);sendQuickPrompt('Phân tích cảnh báo ${escapeHtml(a.alert_id)} (luật ${escapeHtml(a.rule_id)}, IP ${escapeHtml(a.source_ip || '')}, sự cố ${escapeHtml(a.incident_id || '')}) và đánh giá nguy cơ thực tế.')">Ask NOVA</button>
    </div>
  `;
  document.getElementById('alertQuickModal').showModal();
}

function openEventByIdInExplorer(eventId, sourceIp = '') {
  evState.range = 'all';
  evState.from_iso = '';
  evState.to_iso = '';
  evState.window_label = '';
  evState.source_ip = sourceIp || '';
  evState.status_code = '';
  evState.rule_id = '';
  evState.action = '';
  evState.dataset = 'all';
  evState.domain = '';
  evState.attack_type = '';
  evState.q = '';
  evState.page = 1;
  syncEventInputsFromState();
  const navBtn = document.querySelector('[data-nav="view-events"]');
  switchView('events', 'Event Explorer', 'Monitor', navBtn);
  selectEventRow(eventId);
}

/* =========================================================
 * NATIVE ALERT MANAGEMENT (Independent Entity — /api/alerts)
 * ========================================================= */
const alrState = {
  range: 'all',
  status: 'ACTIVE',
  severity: '',
  rule_id: '',
  source_ip: '',
  assigned_to: '',
  acknowledged: '',
  incident_id: '',
  q: '',
  sort: 'desc',
  page: 1,
  page_size: 25,
  total: 0,
  maxPages: 1,
  selectedAlertId: null,
  detailData: null,
  activeDetailTab: 'triage',
};

function setAlertsBanner(show, tone, title, sub, actionsHtml = '') {
  const el = document.getElementById('alrStateBanner');
  el.className = 'state-banner' + (show ? ' show' : '') + (tone ? ' ' + tone : '');
  document.getElementById('alrBannerTitle').innerText = title || '';
  document.getElementById('alrBannerSub').innerText = sub || '';
  document.getElementById('alrBannerActions').innerHTML = actionsHtml;
}

function syncAlertInputsFromState() {
  document.getElementById('alrSearchInput').value = alrState.q || '';
  document.getElementById('alrSevFilter').value = alrState.severity || '';
  document.getElementById('alrRuleFilter').value = alrState.rule_id || '';
  document.getElementById('alrAckFilter').value = alrState.acknowledged || '';
  document.getElementById('alrIpFilter').value = alrState.source_ip || '';
  document.getElementById('alrAssigneeFilter').value = alrState.assigned_to || '';
  document.getElementById('alrIncidentFilter').value = alrState.incident_id || '';
  document.getElementById('alrSortFilter').value = alrState.sort || 'desc';
  document.getElementById('alrPageSize').value = String(alrState.page_size);
  document.querySelectorAll('[data-alr-range]').forEach(b => {
    b.classList.toggle('active', b.getAttribute('data-alr-range') === alrState.range);
  });
  document.querySelectorAll('[data-alr-tab]').forEach(b => {
    b.classList.toggle('active', b.getAttribute('data-alr-tab') === alrState.status);
  });
}

function setAlertsRange(range) {
  alrState.range = range;
  alrState.page = 1;
  syncAlertInputsFromState();
  loadAlertsData();
}

function setAlertStatusTab(st) {
  alrState.status = st;
  alrState.page = 1;
  syncAlertInputsFromState();
  loadAlertsData();
}

function applyAlertFilters() {
  alrState.q = document.getElementById('alrSearchInput').value.trim();
  alrState.severity = document.getElementById('alrSevFilter').value;
  alrState.rule_id = document.getElementById('alrRuleFilter').value;
  alrState.acknowledged = document.getElementById('alrAckFilter').value;
  alrState.source_ip = document.getElementById('alrIpFilter').value.trim();
  alrState.assigned_to = document.getElementById('alrAssigneeFilter').value.trim();
  alrState.incident_id = document.getElementById('alrIncidentFilter').value.trim();
  alrState.sort = document.getElementById('alrSortFilter').value || 'desc';
  alrState.page = 1;
  loadAlertsData();
}

function resetAlertFilters() {
  alrState.range = 'all';
  alrState.status = 'ACTIVE';
  alrState.severity = '';
  alrState.rule_id = '';
  alrState.source_ip = '';
  alrState.assigned_to = '';
  alrState.acknowledged = '';
  alrState.incident_id = '';
  alrState.q = '';
  alrState.sort = 'desc';
  alrState.page = 1;
  syncAlertInputsFromState();
  closeAlertDetail();
  loadAlertsData();
}

function clearSingleAlertFilter(key) {
  alrState[key] = '';
  alrState.page = 1;
  syncAlertInputsFromState();
  loadAlertsData();
}

function openAlertsWithFilters(opts = {}) {
  alrState.range = opts.range || 'all';
  alrState.status = opts.status || 'ACTIVE';
  alrState.severity = opts.severity || '';
  alrState.rule_id = opts.rule_id || '';
  alrState.source_ip = opts.source_ip || '';
  alrState.assigned_to = opts.assigned_to || '';
  alrState.acknowledged = opts.acknowledged || '';
  alrState.incident_id = opts.incident_id || '';
  alrState.q = opts.q || '';
  alrState.page = 1;
  syncAlertInputsFromState();
  closeAlertDetail();
  const navBtn = document.querySelector('[data-nav="view-alerts"]');
  switchView('alerts', 'Alert Management', 'Monitor', navBtn);
}

function openAlertInManagement(alertId) {
  alrState.range = 'all';
  alrState.status = 'ALL';
  alrState.severity = '';
  alrState.rule_id = '';
  alrState.source_ip = '';
  alrState.assigned_to = '';
  alrState.acknowledged = '';
  alrState.incident_id = '';
  alrState.q = '';
  alrState.page = 1;
  syncAlertInputsFromState();
  const navBtn = document.querySelector('[data-nav="view-alerts"]');
  switchView('alerts', 'Alert Management', 'Monitor', navBtn);
  selectAlertRow(alertId);
}

function changeAlertPageSize(val) {
  alrState.page_size = Math.min(100, Math.max(10, parseInt(val, 10) || 25));
  alrState.page = 1;
  loadAlertsData();
}

function goAlertPage(p) {
  const target = Math.max(1, Math.min(alrState.maxPages, p));
  if (target === alrState.page) return;
  alrState.page = target;
  loadAlertsData();
}

async function runDetectionFromAlerts() {
  if (!getApiKey()) { openKeyModal(); return; }
  const r = await fetch('/api/detections/run?lookback_minutes=10', { method: 'POST', headers: authHeaders() });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) { showToast('Run Detection rejected: ' + (d.detail || r.status), 'err'); return; }
  showToast(`Detection scan completed: ${d.triggered || 0} alert(s) evaluated.`, 'ok');
  loadAlertsData();
}

function renderAlertChipsAndFacets(d) {
  const chips = [];
  if (alrState.severity) chips.push({ k: 'severity', lbl: `Severity: ${alrState.severity}` });
  if (alrState.rule_id) chips.push({ k: 'rule_id', lbl: `Rule: ${alrState.rule_id}` });
  if (alrState.acknowledged) chips.push({ k: 'acknowledged', lbl: `Ack: ${alrState.acknowledged}` });
  if (alrState.source_ip) chips.push({ k: 'source_ip', lbl: `IP: ${alrState.source_ip}` });
  if (alrState.assigned_to) chips.push({ k: 'assigned_to', lbl: `Assignee: ${alrState.assigned_to}` });
  if (alrState.incident_id) chips.push({ k: 'incident_id', lbl: `Incident: ${alrState.incident_id}` });
  if (alrState.q) chips.push({ k: 'q', lbl: `Search: "${alrState.q}"` });

  document.getElementById('alrActiveChips').innerHTML = chips.length
    ? chips.map(c => `<span class="ev-chip"><span>${escapeHtml(c.lbl)}</span><button type="button" onclick="clearSingleAlertFilter('${c.k}')" aria-label="Remove ${escapeHtml(c.lbl)}">&times;</button></span>`).join('')
    : '<span style="font-size:11px;color:var(--text-dim);">Independent Alert triage queue — alert actions never modify linked Incident status</span>';

  const f = (d && d.facets) || {};
  const sc = f.status_counts || {};
  document.getElementById('alrCntActive').innerText = fmtNum(sc.ACTIVE || 0);
  document.getElementById('alrCntOpen').innerText = fmtNum(sc.OPEN || 0);
  document.getElementById('alrCntAck').innerText = fmtNum(sc.ACKNOWLEDGED || 0);
  document.getElementById('alrCntInv').innerText = fmtNum(sc.INVESTIGATING || 0);
  document.getElementById('alrCntRes').innerText = fmtNum(sc.RESOLVED || 0);
  document.getElementById('alrCntFp').innerText = fmtNum(sc.FALSE_POSITIVE || 0);
  document.getElementById('alrCntAll').innerText = fmtNum(sc.ALL || 0);

  document.getElementById('alrFacetSummary').innerHTML = `
    <span class="num" style="font-size:11.5px;color:var(--text-muted);">${fmtNum(d ? d.total : 0)} matched</span>
    <span class="badge neutral num">Unack: ${fmtNum(f.unacknowledged_count || 0)}</span>
    <span class="badge ALLOW num">Ack: ${fmtNum(f.acknowledged_count || 0)}</span>
  `;
}

async function loadAlertsData() {
  const btn = document.getElementById('alrRefreshBtn');
  if (!getApiKey()) {
    setAlertsBanner(
      true,
      'warn',
      'SOC API Key Required for Alert Management',
      'Configure a Viewer or Operator SOC API Key to query /api/alerts and triage alerts.',
      `<button class="btn sm" type="button" onclick="openKeyModal()">Configure API Key</button>`
    );
    document.getElementById('alrTableBody').innerHTML = '<tr><td colspan="8" style="color:var(--text-muted);">Authentication required.</td></tr>';
    return;
  }

  btn.disabled = true;
  const qs = new URLSearchParams();
  qs.set('range', alrState.range);
  if (alrState.status && alrState.status !== 'ALL') qs.set('status', alrState.status);
  if (alrState.severity) qs.set('severity', alrState.severity);
  if (alrState.rule_id) qs.set('rule_id', alrState.rule_id);
  if (alrState.source_ip) qs.set('source_ip', alrState.source_ip);
  if (alrState.assigned_to) qs.set('assigned_to', alrState.assigned_to);
  if (alrState.acknowledged) qs.set('acknowledged', alrState.acknowledged);
  if (alrState.incident_id) qs.set('incident_id', alrState.incident_id);
  if (alrState.q) qs.set('q', alrState.q);
  qs.set('sort', alrState.sort);
  qs.set('page', String(alrState.page));
  qs.set('page_size', String(alrState.page_size));

  try {
    const r = await fetch(`/api/alerts?${qs.toString()}`, { headers: authHeaders() });
    if (r.status === 401 || r.status === 403) {
      setAlertsBanner(true, 'err', `Authentication Rejected (HTTP ${r.status})`, 'Update your SOC API Key to load Alert Management.', `<button class="btn sm" type="button" onclick="openKeyModal()">Update API Key</button>`);
      return;
    }
    const d = await r.json();
    if (!r.ok) throw new Error(d.detail || `HTTP ${r.status}`);

    alrState.total = d.total || 0;
    alrState.maxPages = d.max_navigable_pages || 1;
    renderAlertChipsAndFacets(d);

    const rows = d.alerts || [];
    if (alrState.total === 0) {
      setAlertsBanner(
        true,
        'warn',
        'No Alerts in Current Queue View',
        'No correlated alerts match the active tab and filter combination.',
        `<button class="btn sm ghost" type="button" onclick="resetAlertFilters()">Reset Filters</button>`
      );
    } else {
      setAlertsBanner(false, '', '', '', '');
    }

    document.getElementById('alrTableBody').innerHTML = rows.length ? rows.map(a => {
      const selCls = a.alert_id === alrState.selectedAlertId ? ' selected' : '';
      const stCls = a.status === 'FALSE_POSITIVE' ? 'fp' : (a.status === 'RESOLVED' ? 'ALLOW' : (a.status === 'ACKNOWLEDGED' ? 'low' : 'neutral'));
      return `
        <tr class="ev-row${selCls}" data-aid="${escapeHtml(a.alert_id)}" onclick="selectAlertRow('${escapeHtml(a.alert_id)}')">
          <td class="num" style="white-space:nowrap;font-size:11.5px;">${fmtShortTime(a['@timestamp'])}</td>
          <td class="mono" style="white-space:nowrap;font-size:11.5px;color:var(--primary);">${escapeHtml(a.alert_id)}</td>
          <td><span class="badge ${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
          <td style="max-inline-size:210px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(a.rule_id + ' — ' + (a.rule_name || ''))}">
            <span class="mono" style="color:var(--accent);">${escapeHtml(a.rule_id)}</span>
            <span style="color:var(--text-sec);margin-inline-start:4px;">${escapeHtml(a.rule_name || '')}</span>
          </td>
          <td style="white-space:nowrap;">
            ${a.source_ip ? `<button type="button" class="drill-link mono" onclick="event.stopPropagation();jumpInvestigate('${escapeHtml(a.source_ip)}')">${escapeHtml(a.source_ip)}</button>` : '-'}
          </td>
          <td style="white-space:nowrap;">
            <span class="badge ${stCls}">${escapeHtml(a.status)}</span>
            ${a.acknowledged ? '<span class="ack-tag" title="Acknowledged">&#10003; ACK</span>' : ''}
          </td>
          <td style="color:${a.assigned_to ? 'var(--text-sec)' : 'var(--text-dim)'};white-space:nowrap;">${escapeHtml(a.assigned_to || 'Unassigned')}</td>
          <td style="white-space:nowrap;">
            ${a.incident_id ? `<button type="button" class="corr-pill inc" onclick="event.stopPropagation();openIncidentDetail('${escapeHtml(a.incident_id)}')">${escapeHtml(a.incident_id)}</button>` : '<span style="color:var(--text-dim);font-size:11px;">Unlinked</span>'}
          </td>
        </tr>
      `;
    }).join('') : '<tr><td colspan="8" style="color:var(--text-muted);">No alerts match current filters.</td></tr>';

    const startIdx = alrState.total > 0 ? ((d.page - 1) * d.page_size) + 1 : 0;
    const endIdx = alrState.total > 0 ? Math.min(d.page * d.page_size, alrState.total) : 0;
    document.getElementById('alrPagInfo').innerText = `Showing ${fmtNum(startIdx)}–${fmtNum(endIdx)} of ${fmtNum(alrState.total)} alerts`;
    document.getElementById('alrPageNum').innerText = `${d.page} / ${d.max_navigable_pages}`;
    document.getElementById('alrFirstBtn').disabled = !d.has_prev;
    document.getElementById('alrPrevBtn').disabled = !d.has_prev;
    document.getElementById('alrNextBtn').disabled = !d.has_next;
    document.getElementById('alrLastBtn').disabled = !d.has_next;
  } catch (err) {
    setAlertsBanner(true, 'err', 'Failed to Load Alerts', `${err.message || err}`, `<button class="btn sm ghost" type="button" onclick="loadAlertsData()">Retry</button>`);
  } finally {
    btn.disabled = false;
  }
}

async function selectAlertRow(alertId) {
  alrState.selectedAlertId = alertId;
  document.querySelectorAll('#alrTableBody tr.ev-row').forEach(tr => {
    tr.classList.toggle('selected', tr.getAttribute('data-aid') === alertId);
  });
  document.getElementById('alrSplitContainer').classList.add('detail-open');
  document.getElementById('alrDetTitle').innerText = 'Loading alert details...';
  document.getElementById('alrDetId').innerText = alertId;

  try {
    const r = await fetch(`/api/alerts/${encodeURIComponent(alertId)}`, { headers: authHeaders() });
    const d = await r.json();
    if (!r.ok) throw new Error(d.detail || `HTTP ${r.status}`);
    alrState.detailData = d;
    renderAlertDetail(d);
  } catch (err) {
    document.getElementById('alrDetTitle').innerText = 'Failed to load alert detail';
    document.getElementById('alrTriageBody').innerHTML = `<div class="footnote-box">${escapeHtml(err.message || err)}</div>`;
  }
}

function closeAlertDetail() {
  alrState.selectedAlertId = null;
  alrState.detailData = null;
  document.getElementById('alrSplitContainer').classList.remove('detail-open');
  document.querySelectorAll('#alrTableBody tr.ev-row').forEach(tr => tr.classList.remove('selected'));
}

function renderAlertDetail(d) {
  const a = d.alert || {};
  const evs = d.evidence_events || [];
  const inc = d.linked_incident;
  const rule = d.detection_rule;
  const hist = d.change_history || [];

  document.getElementById('alrDetTitle').innerText = `${a.rule_id} — ${a.rule_name || 'Correlated Alert'}`;
  document.getElementById('alrDetId').innerText = `${a.alert_id} • ${fmtShortTime(a['@timestamp'])}`;
  document.getElementById('alrDetIpBtn').disabled = !a.source_ip;
  const ackBtn = document.getElementById('alrAckBtn');
  ackBtn.disabled = Boolean(a.acknowledged);
  ackBtn.innerText = a.acknowledged ? 'Acknowledged' : 'Acknowledge';

  const mitre = rule && rule.mitre_attack
    ? `<button type="button" class="mitre-pill clickable" onclick="openDetectionRule('${escapeHtml(a.rule_id)}')" title="Inspect ${escapeHtml(a.rule_id)} in Detection Engineering">${escapeHtml(a.rule_id)} &bull; ${escapeHtml(rule.mitre_attack.technique_id)} &bull; ${escapeHtml(rule.mitre_attack.tactic)}</button>`
    : (a.rule_id ? `<button type="button" class="corr-pill" onclick="openDetectionRule('${escapeHtml(a.rule_id)}')">Rule ${escapeHtml(a.rule_id)}</button>` : '');
  document.getElementById('alrDetBadges').innerHTML = `
    <span class="badge ${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span>
    <span class="badge ${a.status === 'FALSE_POSITIVE' ? 'fp' : (a.status === 'RESOLVED' ? 'ALLOW' : 'neutral')}">${escapeHtml(a.status)}</span>
    <span class="badge neutral num">Conf ${a.confidence ?? '-'}%</span>
    ${a.acknowledged ? `<span class="badge ALLOW">ACK by ${escapeHtml(a.acknowledged_by || 'operator')}</span>` : '<span class="badge medium">UNACK</span>'}
    ${mitre}
  `;

  document.getElementById('alrTabEvCnt').innerText = `(${evs.length})`;
  document.getElementById('alrTabHistCnt').innerText = `(${hist.length})`;

  // TAB 1: Triage & Details
  const incCardHtml = inc ? `
    <div class="corr-card">
      <div class="corr-card-head">
        <button type="button" class="drill-link mono" onclick="openIncidentDetail('${escapeHtml(inc.incident_id)}')">${escapeHtml(inc.incident_id)}</button>
        <div style="display:flex;gap:5px;">
          <span class="badge ${escapeHtml(inc.severity)}">${escapeHtml(inc.severity)}</span>
          <span class="badge neutral">${escapeHtml(inc.status)}</span>
        </div>
      </div>
      <div style="font-size:12px;color:var(--text-sec);margin-block-end:6px;">${escapeHtml(inc.title || '')}</div>
      <div style="font-size:11px;color:var(--text-muted);margin-block-end:6px;">Response: <span class="mono">${escapeHtml(inc.response_status || '-')}</span> &bull; Events: ${fmtNum(inc.event_count)}</div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;">
        <button class="btn sm" type="button" onclick="openIncidentDetail('${escapeHtml(inc.incident_id)}')">Open Incident Detail &rarr;</button>
        <button class="btn sm ghost" type="button" onclick="showAudit('${escapeHtml(inc.incident_id)}')">Audit Trail</button>
      </div>
    </div>
  ` : '<div class="footnote-box" style="margin-block-start:0;">This alert is not linked to any Incident yet.</div>';

  document.getElementById('alrTriageBody').innerHTML = `
    <div class="footnote-box" style="margin-block-start:0;margin-block-end:10px;">
      <strong>Summary:</strong> ${escapeHtml(a.description || '-')}<br>
      <strong>Source IP:</strong> <button type="button" class="drill-link mono" onclick="jumpInvestigate('${escapeHtml(a.source_ip)}')">${escapeHtml(a.source_ip || '-')}</button> &nbsp;|&nbsp;
      <strong>Target:</strong> <button type="button" class="drill-link mono" onclick="openEventExplorerWithFilters({ range: '30d', domain: '${escapeHtml(a.target || '')}' })">${escapeHtml(a.target || '-')}</button><br>
      <strong>Attack Types:</strong> ${escapeHtml((a.attack_types || []).join(', ') || '-')} &nbsp;|&nbsp;
      <strong>WAF Rules:</strong> <span class="mono">${escapeHtml((a.waf_rule_ids || []).join(', ') || '-')}</span><br>
      <strong>Window:</strong> ${fmtShortTime(a.first_seen)} &rarr; ${fmtShortTime(a.last_seen)} (${fmtNum(a.event_count)} events)
    </div>

    <div class="triage-form">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-block-end:8px;">
        <span class="ecs-group-title" style="margin:0;">Independent Alert Triage</span>
        <span style="font-size:10.5px;color:var(--text-dim);">Operator Role &bull; Does not alter Incident status</span>
      </div>
      <div class="triage-grid">
        <div class="triage-field">
          <label for="alrEditStatus">Alert Status</label>
          <select id="alrEditStatus">
            ${['OPEN', 'ACKNOWLEDGED', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'].map(st => `<option value="${st}" ${a.status === st ? 'selected' : ''}>${st}</option>`).join('')}
          </select>
        </div>
        <div class="triage-field">
          <label for="alrEditSeverity">Alert Severity</label>
          <select id="alrEditSeverity">
            ${['critical', 'high', 'medium', 'low'].map(sv => `<option value="${sv}" ${a.severity === sv ? 'selected' : ''}>${sv.toUpperCase()}</option>`).join('')}
          </select>
        </div>
        <div class="triage-field">
          <label for="alrEditAssignee">Assignee</label>
          <input id="alrEditAssignee" type="text" value="${escapeHtml(a.assigned_to || '')}" placeholder="e.g. soc-analyst-1"/>
        </div>
        <div class="triage-field">
          <label for="alrEditReason">Change Reason (Audit)</label>
          <input id="alrEditReason" type="text" placeholder="Optional reason for audit log"/>
        </div>
      </div>
      <div class="triage-field" style="margin-block-end:8px;">
        <label for="alrEditNotes">Analyst Notes</label>
        <textarea id="alrEditNotes" rows="2" placeholder="Record triage findings or tuning observations...">${escapeHtml(a.notes || '')}</textarea>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:6px;">
        <button class="btn sm ghost" type="button" onclick="openDetectionRule('${escapeHtml(a.rule_id || '')}')">Inspect Rule ${escapeHtml(a.rule_id || '')} &rarr;</button>
        <button class="btn sm" type="button" id="alrSaveTriageBtn" onclick="saveAlertTriage()">Save Alert Triage</button>
      </div>
    </div>

    <div class="ecs-group">
      <div class="ecs-group-title">Linked Incident (Read-Only Reference)</div>
      ${incCardHtml}
      <div style="display:flex;gap:6px;margin-block-start:8px;">
        <input id="alrLinkIncInput" class="mono" type="text" style="flex:1;" value="${escapeHtml(a.incident_id || '')}" placeholder="Link to Incident ID (e.g. INC-2026-000031)"/>
        <button class="btn sm ghost" type="button" onclick="linkSelectedAlertIncident()">Link Incident</button>
      </div>
    </div>
  `;

  // TAB 2: Evidence Events (Resolved from filebeat-* via evidence_event_ids)
  document.getElementById('alrEvidenceBody').innerHTML = evs.length ? `
    <div style="font-size:11.5px;color:var(--text-muted);margin-block-end:8px;">
      Resolved <strong>${evs.length}</strong> of ${(a.evidence_event_ids || []).length} raw evidence event(s) from <span class="mono">filebeat-*</span>. Click Inspect to open Raw Log &amp; Parsed ECS in Event Explorer.
    </div>
    <div class="table-wrapper compact" tabindex="0" role="region" aria-label="Alert Evidence Events">
      <table>
        <thead>
          <tr><th>Timestamp</th><th>Action</th><th>HTTP</th><th>URL Path</th><th>Rule</th><th></th></tr>
        </thead>
        <tbody>
          ${evs.map(e => `
            <tr>
              <td class="num" style="white-space:nowrap;font-size:11px;">${fmtShortTime(e.timestamp)}</td>
              <td><span class="badge ${escapeHtml(e.waf_action || 'neutral')}">${escapeHtml(e.waf_action || '-')}</span></td>
              <td class="mono" style="white-space:nowrap;font-size:11px;">${escapeHtml(e.method || '-')} ${e.status_code || '-'}</td>
              <td class="mono" style="max-inline-size:165px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(e.url_path || '/')}">${escapeHtml(e.url_path || '/')}</td>
              <td class="mono" style="font-size:11px;">${escapeHtml(e.rule_id || '-')}</td>
              <td><button class="btn sm ghost" type="button" onclick="openEventByIdInExplorer('${escapeHtml(e.event_id)}','${escapeHtml(e.source_ip || '')}')">Inspect</button></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  ` : `<div class="footnote-box" style="margin-block-start:0;">No evidence_event_ids resolved in filebeat-* (IDs recorded: ${escapeHtml((a.evidence_event_ids || []).join(', ') || 'none')}).</div>`;

  // TAB 3: Change History (Immutable soc-alert-actions)
  document.getElementById('alrHistoryBody').innerHTML = `
    <div class="table-wrapper compact" tabindex="0" role="region" aria-label="Alert Change History">
      <table>
        <thead>
          <tr><th>Timestamp</th><th>Action</th><th>Actor</th><th>Change</th><th>Details</th></tr>
        </thead>
        <tbody>
          ${hist.map(h => `
            <tr>
              <td class="num" style="white-space:nowrap;font-size:11px;">${fmtShortTime(h['@timestamp'])}</td>
              <td class="mono" style="font-size:11px;"><strong>${escapeHtml(h.action_type)}</strong></td>
              <td class="mono" style="font-size:11px;">${escapeHtml(h.actor)}</td>
              <td style="white-space:nowrap;font-size:11px;">${escapeHtml(h.previous_value || '-')} &rarr; ${escapeHtml(h.new_value || '-')}</td>
              <td style="font-size:11.5px;color:var(--text-sec);">${escapeHtml(h.details || '')}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;

  // TAB 4: Raw Alert JSON
  document.getElementById('alrJsonPre').innerHTML = syntaxHighlightJson(a);
}

async function acknowledgeSelectedAlert() {
  const alertId = alrState.selectedAlertId;
  if (!alertId) return;
  const btn = document.getElementById('alrAckBtn');
  btn.disabled = true;
  try {
    const r = await fetch(`/api/alerts/${encodeURIComponent(alertId)}/acknowledge`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ note: 'Acknowledged from ORBIT SIEM Alert Management' }),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      showToast(`Acknowledge rejected (HTTP ${r.status}): ${d.detail || 'Operator key required'}`, 'err');
      btn.disabled = false;
      return;
    }
    showToast(`Alert ${alertId} acknowledged (linked Incident untouched).`, 'ok');
    await loadAlertsData();
    await selectAlertRow(alertId);
  } catch {
    showToast('Connection error acknowledging alert.', 'err');
    btn.disabled = false;
  }
}

async function saveAlertTriage() {
  const alertId = alrState.selectedAlertId;
  if (!alertId) return;
  const btn = document.getElementById('alrSaveTriageBtn');
  btn.disabled = true;
  try {
    const payload = {
      status: document.getElementById('alrEditStatus').value,
      severity: document.getElementById('alrEditSeverity').value,
      assigned_to: document.getElementById('alrEditAssignee').value.trim(),
      notes: document.getElementById('alrEditNotes').value.trim(),
      reason: document.getElementById('alrEditReason').value.trim() || undefined,
    };
    const r = await fetch(`/api/alerts/${encodeURIComponent(alertId)}`, {
      method: 'PATCH',
      headers: authHeaders(),
      body: JSON.stringify(payload),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      showToast(`Update rejected (HTTP ${r.status}): ${d.detail || 'Operator key required'}`, 'err');
      return;
    }
    showToast(`Saved triage updates on ${alertId} (audit recorded; Incident untouched).`, 'ok');
    await loadAlertsData();
    await selectAlertRow(alertId);
  } finally {
    btn.disabled = false;
  }
}

async function linkSelectedAlertIncident() {
  const alertId = alrState.selectedAlertId;
  const incId = document.getElementById('alrLinkIncInput').value.trim();
  if (!alertId || !incId) return;
  const r = await fetch(`/api/alerts/${encodeURIComponent(alertId)}/link-incident`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify({ incident_id: incId }),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) {
    showToast(`Link failed (HTTP ${r.status}): ${d.detail || 'Error'}`, 'err');
    return;
  }
  showToast(`Linked ${alertId} to ${incId} (Incident status untouched).`, 'ok');
  await loadAlertsData();
  await selectAlertRow(alertId);
}

const ALR_TABS = [
  { key: 'triage', btn: 'alrTabBtnTriage', panel: 'alrPanelTriage' },
  { key: 'evidence', btn: 'alrTabBtnEvidence', panel: 'alrPanelEvidence' },
  { key: 'history', btn: 'alrTabBtnHistory', panel: 'alrPanelHistory' },
  { key: 'json', btn: 'alrTabBtnJson', panel: 'alrPanelJson' },
];

function selectAlrDetailTab(key) {
  alrState.activeDetailTab = key;
  for (const t of ALR_TABS) {
    const isSel = t.key === key;
    const btn = document.getElementById(t.btn);
    const panel = document.getElementById(t.panel);
    btn.setAttribute('aria-selected', isSel ? 'true' : 'false');
    if (isSel) {
      panel.removeAttribute('hidden');
      panel.setAttribute('tabindex', '0');
    } else {
      panel.setAttribute('hidden', 'until-found');
      panel.removeAttribute('tabindex');
    }
  }
}

function handleAlrTabKeydown(e) {
  const keys = ALR_TABS.map(t => t.key);
  const idx = keys.indexOf(alrState.activeDetailTab);
  if (idx < 0) return;
  let next = -1;
  if (e.key === 'ArrowRight') next = (idx + 1) % keys.length;
  else if (e.key === 'ArrowLeft') next = (idx - 1 + keys.length) % keys.length;
  else if (e.key === 'Home') next = 0;
  else if (e.key === 'End') next = keys.length - 1;
  if (next >= 0) {
    e.preventDefault();
    selectAlrDetailTab(keys[next]);
    document.getElementById(ALR_TABS[next].btn).focus();
  }
}

for (const t of ALR_TABS) {
  const p = document.getElementById(t.panel);
  if (p) p.addEventListener('beforematch', () => selectAlrDetailTab(t.key));
}

function drillAlertIp() {
  const ip = alrState.detailData?.alert?.source_ip;
  if (ip) jumpInvestigate(ip);
}

function analyzeSelectedAlertWithNova() {
  if (!getApiKey()) { openKeyModal(); return; }
  const a = alrState.detailData?.alert;
  if (!a) return;
  openNovaDrawer();
  setNovaContext(`Alert: ${a.alert_id} • ${a.rule_id} (${(a.severity || '').toUpperCase()})`);
  startNewChat(false);
  sendQuickPrompt(`Phân tích chi tiết cảnh báo ${a.alert_id} (luật ${a.rule_id} - ${a.rule_name}, mức ${a.severity}, độ tin cậy ${a.confidence}%, IP nguồn ${a.source_ip}, mục tiêu ${a.target}, sự cố liên kết ${a.incident_id || 'chưa có'}): kiểm tra bằng chứng tấn công, đánh giá xem có phải false positive không và khuyến nghị bước triage cho SOC Analyst.`);
}

async function copyAlertJson() {
  if (!alrState.detailData?.alert) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(alrState.detailData.alert, null, 2));
    showToast('Copied Alert JSON to clipboard.', 'ok');
  } catch {
    showToast('Clipboard permission unavailable in this browser context.', 'err');
  }
}

/* =========================================================
 * NATIVE DETECTION ENGINEERING (/api/detections/rules/*)
 * ========================================================= */
const detState = {
  config: null,
  telemetry: {},
  history: [],
  audit: [],
  userRole: 'readonly',
  username: '',
  selectedRuleId: 'DET-001',
  activeDetailTab: 'config',
  lowerTab: 'snapshots',
  lastDryRun: null,
  pendingRollback: null,
};

function isOperatorRole() {
  return detState.userRole === 'admin' || detState.userRole === 'operator';
}

function setDetectionsBanner(show, tone, title, sub, actionsHtml = '') {
  const el = document.getElementById('detStateBanner');
  el.className = 'state-banner' + (show ? ' show' : '') + (tone ? ' ' + tone : '');
  document.getElementById('detBannerTitle').innerText = title || '';
  document.getElementById('detBannerSub').innerText = sub || '';
  document.getElementById('detBannerActions').innerHTML = actionsHtml;
}

function getRuleThresholdMeta(rule) {
  const t = detState.telemetry[rule.id] || {};
  const field = t.threshold_field || (
    rule.id === 'DET-003' ? 'distinct_threshold'
    : (rule.id === 'DET-005' ? 'high_volume_threshold' : 'threshold')
  );
  const label = t.threshold_label || (
    field === 'distinct_threshold' ? 'Distinct Attack Classes'
    : (field === 'high_volume_threshold' ? 'High-Volume Burst Threshold' : 'Event Threshold')
  );
  const minVal = field === 'distinct_threshold' ? 2 : 1;
  const maxVal = field === 'distinct_threshold' ? 50 : 10000;
  const val = rule[field] != null ? rule[field] : (field === 'distinct_threshold' ? 3 : 1);
  return { field, label, minVal, maxVal, val };
}

function updateDetRoleTopbar() {
  const badge = document.getElementById('detRoleBadge');
  const runBtn = document.getElementById('detRunCycleBtn');
  const op = isOperatorRole();
  if (!getApiKey() || !detState.config) {
    badge.className = 'role-pill';
    badge.innerText = 'Role: Unauthenticated';
    runBtn.disabled = true;
    return;
  }
  if (op) {
    badge.className = 'role-pill operator';
    badge.innerText = `Operator (${detState.username || 'admin'})`;
    runBtn.disabled = false;
    runBtn.title = 'Run detection evaluation cycle now';
  } else {
    badge.className = 'role-pill viewer';
    badge.innerText = `Viewer — Read-Only`;
    runBtn.disabled = true;
    runBtn.title = 'Operator role required (HTTP 403)';
  }
}

async function loadDetectionsData(preferredRuleId = null) {
  const btn = document.getElementById('detRefreshBtn');
  if (!getApiKey()) {
    detState.config = null;
    updateDetRoleTopbar();
    setDetectionsBanner(
      true,
      'warn',
      'SOC API Key Required for Detection Engineering',
      'Configure a Viewer key (read-only inspection) or Operator key (rule tuning, Dry-Run simulator, and rollback) to load /api/detections/rules.',
      `<button class="btn sm" type="button" onclick="openKeyModal()">Configure API Key</button>`
    );
    document.getElementById('detRulesTableBody').innerHTML = '<tr><td colspan="6" style="color:var(--text-muted);">Authentication required.</td></tr>';
    return;
  }

  btn.disabled = true;
  try {
    const [rRules, rHist, rAudit] = await Promise.all([
      fetch('/api/detections/rules', { headers: authHeaders() }),
      fetch('/api/detections/rules/history?limit=30', { headers: authHeaders() }),
      fetch('/api/detections/rules/audit?limit=60', { headers: authHeaders() }),
    ]);

    if (rRules.status === 401 || rRules.status === 403) {
      detState.config = null;
      updateDetRoleTopbar();
      setDetectionsBanner(
        true,
        'err',
        `Authentication Rejected (HTTP ${rRules.status})`,
        'The configured X-SOC-API-Key was rejected by SOC Backend. Update your key to access Detection Engineering.',
        `<button class="btn sm" type="button" onclick="openKeyModal()">Update API Key</button>`
      );
      return;
    }

    const dRules = await rRules.json();
    if (!rRules.ok) throw new Error(dRules.detail || `HTTP ${rRules.status}`);
    const dHist = rHist.ok ? await rHist.json() : { history: [] };
    const dAudit = rAudit.ok ? await rAudit.json() : { actions: [] };

    detState.config = dRules.config || { version: 1, rules: [] };
    detState.telemetry = dRules.telemetry || {};
    detState.userRole = dRules.user_role || 'readonly';
    detState.username = dRules.username || '';
    detState.history = dHist.history || [];
    detState.audit = dAudit.actions || [];

    updateDetRoleTopbar();
    if (!isOperatorRole()) {
      setDetectionsBanner(
        true,
        'warn',
        'Viewer Role (Read-Only Access)',
        'You can inspect all 6 Detection Rules, MITRE ATT&CK mappings, detection logic, False Positive notes, version snapshots, and audit trail. Editing rules, toggling state, running Dry-Run, or rolling back requires an Operator API Key (HTTP 403 enforced by backend).',
        `<button class="btn sm ghost" type="button" onclick="openKeyModal()">Switch API Key</button>`
      );
    } else {
      setDetectionsBanner(false, '', '', '', '');
    }

    const rules = detState.config.rules || [];
    if (preferredRuleId && rules.some(r => r.id === preferredRuleId)) {
      detState.selectedRuleId = preferredRuleId;
    } else if (!rules.some(r => r.id === detState.selectedRuleId) && rules.length) {
      detState.selectedRuleId = rules[0].id;
    }

    renderDetectionsSummary();
    renderDetectionsTable();
    renderDetectionHistoryAndAudit();
    if (detState.selectedRuleId) {
      renderDetectionInspector(detState.selectedRuleId);
    }
  } catch (err) {
    setDetectionsBanner(
      true,
      'err',
      'Failed to Load Detection Rules',
      `${err.message || err}`,
      `<button class="btn sm ghost" type="button" onclick="loadDetectionsData()">Retry</button>`
    );
  } finally {
    btn.disabled = false;
  }
}

function renderDetectionsSummary() {
  const cfg = detState.config || { version: 0, rules: [] };
  const rules = cfg.rules || [];
  const enabledCnt = rules.filter(r => r.enabled).length;
  const techSet = new Set();
  const tacticSet = new Set();
  let totalAlerts = 0;
  let activeAlerts = 0;

  for (const r of rules) {
    if (r.mitre_attack?.technique_id) techSet.add(r.mitre_attack.technique_id);
    if (r.mitre_attack?.tactic) tacticSet.add(r.mitre_attack.tactic);
    const t = detState.telemetry[r.id] || {};
    totalAlerts += Number(t.total_alerts || 0);
    activeAlerts += Number(t.active_alerts || 0);
  }

  document.getElementById('detVersionBadge').innerText = `v${cfg.version || 1}`;
  document.getElementById('detKpiEnabled').innerText = `${enabledCnt} / ${rules.length}`;
  document.getElementById('detKpiScanSub').innerText = `Scan interval: ${cfg.scan_interval_seconds || 10}s (auto-reload)`;
  document.getElementById('detKpiVer').innerText = `v${cfg.version || 1}`;
  document.getElementById('detKpiSnaps').innerText = `${detState.history.length} archived`;
  document.getElementById('detKpiUpdatedSub').innerText = `Updated by: ${cfg.updated_by || 'system'}`;
  document.getElementById('detKpiMitre').innerText = fmtNum(techSet.size);
  document.getElementById('detKpiTacticsSub').innerText = `${tacticSet.size} ATT&CK tactics mapped`;
  document.getElementById('detKpiAlerts').innerText = fmtNum(totalAlerts);
  document.getElementById('detKpiActiveAlertsSub').innerText = `Active queue: ${fmtNum(activeAlerts)}`;
}

function renderDetectionsTable() {
  const rules = (detState.config && detState.config.rules) || [];
  const op = isOperatorRole();
  const switchRoleAttr = 'switch' in HTMLInputElement.prototype ? '' : ' role="switch"';

  document.getElementById('detRulesTableBody').innerHTML = rules.length ? rules.map(r => {
    const selCls = r.id === detState.selectedRuleId ? ' selected' : '';
    const tm = getRuleThresholdMeta(r);
    const tel = detState.telemetry[r.id] || {};
    const mitre = r.mitre_attack
      ? `<span class="mitre-pill" style="white-space:nowrap;">${escapeHtml(r.mitre_attack.technique_id)}</span><div style="font-size:10px;color:var(--text-muted);margin-block-start:2px;white-space:nowrap;">${escapeHtml(r.mitre_attack.tactic)}</div>`
      : '<span style="color:var(--text-dim);">-</span>';
    return `
      <tr class="ev-row${selCls}" data-detid="${escapeHtml(r.id)}" onclick="selectDetectionRule('${escapeHtml(r.id)}')">
        <td>
          <div style="display:flex;align-items:center;gap:6px;">
            <span class="mono" style="color:var(--primary);font-weight:700;">${escapeHtml(r.id)}</span>
            ${tel.auto_block_eligible ? '<span class="badge BLOCK" style="font-size:9.5px;padding:1px 5px;" title="Eligible for Automated WAF Blocking">AUTO-BLK</span>' : ''}
          </div>
          <div style="font-size:12px;color:var(--text-main);font-weight:600;">${escapeHtml(r.name)}</div>
        </td>
        <td style="white-space:nowrap;">
          <span class="badge ${escapeHtml(r.severity)}">${escapeHtml(r.severity)}</span>
          <div class="num" style="font-size:10.5px;color:var(--text-muted);margin-block-start:2px;">Conf ${r.confidence}%</div>
        </td>
        <td class="mono" style="white-space:nowrap;font-size:11.5px;">
          <strong>${fmtNum(tm.val)}</strong> / ${fmtNum(r.window_minutes)}m
          <div style="font-size:10px;color:var(--text-dim);font-family:inherit;">${escapeHtml(tm.field)}</div>
        </td>
        <td>${mitre}</td>
        <td class="td-num">
          <strong>${fmtNum(tel.total_alerts || 0)}</strong>
          <div style="font-size:10px;color:${(tel.active_alerts || 0) > 0 ? 'var(--sev-medium)' : 'var(--text-dim)'};">${fmtNum(tel.active_alerts || 0)} active</div>
        </td>
        <td onclick="event.stopPropagation()">
          <label class="det-switch-wrap${op ? '' : ' disabled'}" title="${op ? 'Toggle rule enabled/disabled' : 'Operator role required (HTTP 403)'}">
            <input type="checkbox" switch${switchRoleAttr} ${r.enabled ? 'checked' : ''} ${op ? '' : 'disabled'} aria-label="Enable ${escapeHtml(r.id)}" onchange="toggleRuleEnabled('${escapeHtml(r.id)}', this.checked, this)"/>
            <span style="font-size:11px;font-weight:600;color:${r.enabled ? 'var(--accent)' : 'var(--text-dim)'};">${r.enabled ? 'ON' : 'OFF'}</span>
          </label>
        </td>
      </tr>
    `;
  }).join('') : '<tr><td colspan="6" style="color:var(--text-muted);">No detection rules loaded.</td></tr>';
}

function setDetLowerTab(tab) {
  detState.lowerTab = tab;
  document.getElementById('detHistTabSnaps').classList.toggle('active', tab === 'snapshots');
  document.getElementById('detHistTabAudit').classList.toggle('active', tab === 'audit');
  document.getElementById('detLowerSnapshots').style.display = tab === 'snapshots' ? 'block' : 'none';
  document.getElementById('detLowerAudit').style.display = tab === 'audit' ? 'block' : 'none';
}

function renderDetectionHistoryAndAudit() {
  const op = isOperatorRole();
  document.getElementById('detSnapCnt').innerText = `(${detState.history.length})`;
  document.getElementById('detAuditCnt').innerText = `(${detState.audit.length})`;

  document.getElementById('detHistoryTableBody').innerHTML = detState.history.length ? detState.history.map(h => `
    <tr>
      <td class="mono" style="white-space:nowrap;color:var(--primary);font-weight:700;">v${escapeHtml(h.version)}</td>
      <td class="num" style="white-space:nowrap;font-size:11px;">${fmtShortTime(h.archived_at || h.updated_at)}</td>
      <td class="mono" style="font-size:11px;">${escapeHtml(h.updated_by || 'system')}</td>
      <td class="num" style="white-space:nowrap;font-size:11px;">${h.rules_enabled}/${h.rules_total}</td>
      <td style="font-size:11.5px;color:var(--text-sec);max-inline-size:210px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(h.change_note || h.filename)}">${escapeHtml(h.change_note || h.filename)}</td>
      <td style="white-space:nowrap;">
        <button type="button" class="btn sm warn" ${op ? '' : 'disabled'} title="${op ? 'Rollback rules.json to snapshot v' + h.version : 'Operator role required (HTTP 403)'}" onclick="openRollbackModal(${Number(h.version)})">Rollback</button>
      </td>
    </tr>
  `).join('') : '<tr><td colspan="6" style="color:var(--text-muted);">No archived snapshots yet. Editing a rule automatically archives the previous version.</td></tr>';

  document.getElementById('detGlobalAuditBody').innerHTML = detState.audit.length ? detState.audit.map(a => `
    <tr>
      <td class="num" style="white-space:nowrap;font-size:11px;">${fmtShortTime(a['@timestamp'])}</td>
      <td class="mono" style="font-size:11px;"><strong>${escapeHtml(a.action_type)}</strong></td>
      <td class="mono" style="font-size:11px;color:var(--accent);">${escapeHtml(a.rule_id)}</td>
      <td class="mono" style="font-size:11px;">${escapeHtml(a.actor)}</td>
      <td class="mono" style="white-space:nowrap;font-size:11px;">v${a.previous_version} &rarr; v${a.new_version}</td>
      <td style="font-size:11.5px;color:var(--text-sec);">${escapeHtml(a.changes_summary || a.change_note || '')}</td>
    </tr>
  `).join('') : '<tr><td colspan="6" style="color:var(--text-muted);">No rule change audit records yet in soc-detection-actions.</td></tr>';
}

function selectDetectionRule(ruleId) {
  detState.selectedRuleId = ruleId;
  detState.lastDryRun = null;
  document.querySelectorAll('#detRulesTableBody tr.ev-row').forEach(tr => {
    tr.classList.toggle('selected', tr.getAttribute('data-detid') === ruleId);
  });
  renderDetectionInspector(ruleId);
}

function openDetectionRule(ruleId) {
  if (ruleId) detState.selectedRuleId = ruleId;
  const navBtn = document.querySelector('[data-nav="view-detections"]');
  switchView('detections', 'Detection Rules', 'Detection Engineering', navBtn);
  if (ruleId) loadDetectionsData(ruleId);
}

function renderDetectionInspector(ruleId) {
  const rules = (detState.config && detState.config.rules) || [];
  const rule = rules.find(r => r.id === ruleId);
  if (!rule) return;
  const op = isOperatorRole();
  const tm = getRuleThresholdMeta(rule);
  const tel = detState.telemetry[rule.id] || {};
  const m = rule.mitre_attack || { tactic: '', technique_id: '', technique_name: '' };
  const ruleAudits = detState.audit.filter(a => a.rule_id === rule.id || a.rule_id === 'ALL');

  document.getElementById('detInspectorTitle').innerText = `${rule.id} — ${rule.name}`;
  document.getElementById('detInspectorSub').innerText = `Config v${detState.config.version} • Last alert: ${fmtShortTime(tel.last_triggered_at)}`;
  document.getElementById('detInspectorBadges').innerHTML = `
    <span class="badge ${escapeHtml(rule.severity)}">${escapeHtml(rule.severity)}</span>
    <span class="badge ${rule.enabled ? 'ALLOW' : 'closed'}">${rule.enabled ? 'ENABLED' : 'DISABLED'}</span>
    <span class="badge neutral num">Conf ${rule.confidence}%</span>
    ${m.technique_id ? `<span class="mitre-pill">${escapeHtml(m.technique_id)} &bull; ${escapeHtml(m.tactic)}</span>` : ''}
    ${tel.auto_block_eligible ? '<span class="badge BLOCK">Auto-Block Eligible</span>' : '<span class="badge neutral">Alert &amp; Incident Only</span>'}
  `;
  document.getElementById('detRuleAudCnt').innerText = `(${ruleAudits.length})`;

  const disAttr = op ? '' : 'disabled';

  // TAB 1: Config & Tuning Form
  document.getElementById('detConfigBody').innerHTML = `
    <form id="detEditForm" onsubmit="event.preventDefault(); saveDetectionRule();" novalidate>
      <div class="triage-form" style="margin-block-start:0;">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-block-end:8px;gap:8px;flex-wrap:wrap;">
          <span class="ecs-group-title" style="margin:0;">Rule Parameters &amp; Threshold Tuning</span>
          <span style="font-size:10.5px;color:var(--text-dim);">${op ? 'Saving archives snapshot &amp; increments version' : 'Read-Only (Viewer Role)'}</span>
        </div>

        <div class="triage-field" style="margin-block-end:8px;">
          <label for="detFrmName">Rule Name</label>
          <input id="detFrmName" type="text" required minlength="3" maxlength="120" value="${escapeHtml(rule.name)}" ${disAttr}/>
          <div class="field-err-msg">Enter a rule name between 3 and 120 characters.</div>
        </div>

        <div class="triage-grid">
          <div class="triage-field">
            <label for="detFrmEnabled">Status</label>
            <select id="detFrmEnabled" ${disAttr}>
              <option value="true" ${rule.enabled ? 'selected' : ''}>ENABLED (Active)</option>
              <option value="false" ${!rule.enabled ? 'selected' : ''}>DISABLED (Paused)</option>
            </select>
          </div>
          <div class="triage-field">
            <label for="detFrmSeverity">Severity</label>
            <select id="detFrmSeverity" ${disAttr}>
              ${['critical', 'high', 'medium', 'low'].map(sv => `<option value="${sv}" ${rule.severity === sv ? 'selected' : ''}>${sv.toUpperCase()}</option>`).join('')}
            </select>
          </div>
          <div class="triage-field">
            <label for="detFrmThreshold">${escapeHtml(tm.label)} (${tm.minVal}–${tm.maxVal})</label>
            <input id="detFrmThreshold" type="number" required min="${tm.minVal}" max="${tm.maxVal}" value="${Number(tm.val)}" ${disAttr}/>
            <div class="field-err-msg">Enter an integer between ${tm.minVal} and ${tm.maxVal}.</div>
          </div>
          <div class="triage-field">
            <label for="detFrmWindow">Window Minutes (1–1440)</label>
            <input id="detFrmWindow" type="number" required min="1" max="1440" value="${Number(rule.window_minutes)}" ${disAttr}/>
            <div class="field-err-msg">Window must be between 1 and 1440 minutes.</div>
          </div>
          <div class="triage-field">
            <label for="detFrmConfidence">Confidence % (1–100)</label>
            <input id="detFrmConfidence" type="number" required min="1" max="100" value="${Number(rule.confidence)}" ${disAttr}/>
            <div class="field-err-msg">Confidence must be between 1 and 100.</div>
          </div>
          <div class="triage-field">
            <label for="detFrmMitreId">MITRE Technique ID</label>
            <input id="detFrmMitreId" type="text" required minlength="2" maxlength="32" value="${escapeHtml(m.technique_id)}" placeholder="e.g. T1190" ${disAttr}/>
            <div class="field-err-msg">Provide a valid MITRE Technique ID (e.g. T1190).</div>
          </div>
          <div class="triage-field">
            <label for="detFrmMitreTactic">MITRE Tactic</label>
            <input id="detFrmMitreTactic" type="text" required minlength="2" maxlength="80" value="${escapeHtml(m.tactic)}" placeholder="e.g. Initial Access" ${disAttr}/>
            <div class="field-err-msg">Provide a MITRE Tactic name.</div>
          </div>
          <div class="triage-field">
            <label for="detFrmMitreName">MITRE Technique Name</label>
            <input id="detFrmMitreName" type="text" required minlength="2" maxlength="120" value="${escapeHtml(m.technique_name)}" placeholder="e.g. Exploit Public-Facing Application" ${disAttr}/>
            <div class="field-err-msg">Provide a MITRE Technique Name.</div>
          </div>
        </div>

        <div class="triage-field" style="margin-block-end:8px;">
          <label for="detFrmDesc">Rule Description</label>
          <textarea id="detFrmDesc" rows="2" maxlength="400" ${disAttr}>${escapeHtml(rule.description || '')}</textarea>
        </div>

        <div class="triage-field" style="margin-block-end:8px;">
          <label for="detFrmFpNotes">False Positive &amp; CRS Tuning Notes</label>
          <textarea id="detFrmFpNotes" rows="3" maxlength="1200" ${disAttr}>${escapeHtml(rule.false_positive_notes || '')}</textarea>
        </div>

        <div class="triage-field" style="margin-block-end:10px;">
          <label for="detFrmChangeNote">Change Note (Version Snapshot &amp; Audit Log)</label>
          <input id="detFrmChangeNote" type="text" maxlength="240" placeholder="Reason for tuning change (recorded in snapshot &amp; soc-detection-actions)" ${disAttr}/>
        </div>

        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <button class="btn sm ghost" type="button" ${disAttr} title="${op ? 'Simulate current unsaved form parameters on live ES data (zero side effects)' : 'Operator role required (HTTP 403)'}" onclick="jumpToDryRunWithForm()">Dry-Run Unsaved &rarr;</button>
          <div style="display:flex;gap:6px;">
            <button class="btn sm ghost" type="button" onclick="renderDetectionInspector('${escapeHtml(rule.id)}')">Reset Form</button>
            <button class="btn sm" type="submit" id="detSaveRuleBtn" ${disAttr} title="${op ? 'Validate, archive previous version, and save' : 'Operator role required (HTTP 403)'}">Save Rule (New Version)</button>
          </div>
        </div>
      </div>
    </form>
  `;

  // TAB 2: Detection Logic Explanation & False Positive Notes
  document.getElementById('detLogicBody').innerHTML = `
    <div class="ecs-group">
      <div class="ecs-group-title">Detection Logic Explanation (detection_service.py)</div>
      <div class="det-logic-box">
        ${escapeHtml(rule.logic_explanation || rule.description || 'No logic explanation configured.')}
      </div>
      <div class="kv-grid">
        <div class="kv-item">
          <div class="kv-k">Active Trigger Condition</div>
          <div class="kv-v mono" style="font-size:11.5px;">${escapeHtml(tm.field)} &ge; ${fmtNum(tm.val)} in ${fmtNum(rule.window_minutes)}m</div>
        </div>
        <div class="kv-item">
          <div class="kv-k">Auto-Response Policy</div>
          <div class="kv-v">${tel.auto_block_eligible ? '<span class="badge BLOCK">AUTO-BLOCK ELIGIBLE</span>' : '<span class="badge neutral">ALERT / INCIDENT ONLY</span>'}</div>
        </div>
      </div>
    </div>

    <div class="ecs-group">
      <div class="ecs-group-title">MITRE ATT&amp;CK Mapping</div>
      <div class="kv-grid cols-3">
        <div class="kv-item"><div class="kv-k">Tactic</div><div class="kv-v" style="font-size:12px;">${escapeHtml(m.tactic || '-')}</div></div>
        <div class="kv-item"><div class="kv-k">Technique ID</div><div class="kv-v mono" style="color:var(--secondary);">${escapeHtml(m.technique_id || '-')}</div></div>
        <div class="kv-item"><div class="kv-k">Technique Name</div><div class="kv-v" style="font-size:12px;">${escapeHtml(m.technique_name || '-')}</div></div>
      </div>
    </div>

    <div class="ecs-group">
      <div class="ecs-group-title">False Positive &amp; CRS Tuning Guidance</div>
      <div class="det-fp-box">
        ${escapeHtml(rule.false_positive_notes || 'No false positive notes documented yet.')}
      </div>
      ${op ? `<button class="btn sm ghost" type="button" onclick="selectDetDetailTab('config');document.getElementById('detFrmFpNotes').focus();">Edit False Positive Notes &rarr;</button>` : ''}
    </div>

    <div class="ecs-group">
      <div class="ecs-group-title">Live Telemetry (soc-alerts)</div>
      <div class="kv-grid cols-3">
        <div class="kv-item"><div class="kv-k">Total Alerts</div><div class="kv-v num">${fmtNum(tel.total_alerts || 0)}</div></div>
        <div class="kv-item"><div class="kv-k">Active Alerts</div><div class="kv-v num">${fmtNum(tel.active_alerts || 0)}</div></div>
        <div class="kv-item"><div class="kv-k">Last Triggered</div><div class="kv-v" style="font-size:11px;">${fmtShortTime(tel.last_triggered_at)}</div></div>
      </div>
    </div>
  `;

  // TAB 3: Live Dry-Run Simulator (Zero Side Effects)
  renderDryRunPanel(rule);

  // TAB 4: Rule-Scoped Audit History
  document.getElementById('detRuleAuditBody').innerHTML = ruleAudits.length ? `
    <div style="font-size:11.5px;color:var(--text-muted);margin-block-end:8px;">
      Audit entries for <span class="mono">${escapeHtml(rule.id)}</span> and global rollback events in <span class="mono">soc-detection-actions</span>.
    </div>
    <div class="table-wrapper compact" tabindex="0" role="region" aria-label="Rule Audit Trail">
      <table>
        <thead><tr><th>Timestamp</th><th>Action</th><th>Actor</th><th>Version</th><th>Changes</th></tr></thead>
        <tbody>
          ${ruleAudits.map(a => `
            <tr>
              <td class="num" style="white-space:nowrap;font-size:11px;">${fmtShortTime(a['@timestamp'])}</td>
              <td class="mono" style="font-size:11px;"><strong>${escapeHtml(a.action_type)}</strong></td>
              <td class="mono" style="font-size:11px;">${escapeHtml(a.actor)}</td>
              <td class="mono" style="white-space:nowrap;font-size:11px;">v${a.previous_version} &rarr; v${a.new_version}</td>
              <td style="font-size:11.5px;color:var(--text-sec);">${escapeHtml(a.changes_summary || a.change_note || '')}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  ` : `<div class="footnote-box" style="margin-block-start:0;">No configuration audit records yet for ${escapeHtml(rule.id)}. Edit or toggle the rule as an Operator to record versioned audit trails.</div>`;
}

function renderDryRunPanel(rule) {
  const op = isOperatorRole();
  const res = detState.lastDryRun && detState.lastDryRun.rule_id === rule.id ? detState.lastDryRun : null;
  let resultsHtml = '<div class="footnote-box" style="margin-block-start:0;">Select a historical lookback window and click <strong>Execute Dry-Run</strong> to evaluate this rule directly against real canonical events in <span class="mono">filebeat-*</span>.</div>';

  if (res) {
    const matches = res.would_trigger || [];
    resultsHtml = `
      <div class="dryrun-metrics">
        <div class="kv-item"><div class="kv-k">Events Scanned</div><div class="kv-v num">${fmtNum(res.events_scanned)}</div></div>
        <div class="kv-item"><div class="kv-k">Would Trigger</div><div class="kv-v num" style="color:${matches.length ? 'var(--sev-high)' : 'var(--accent)'};">${fmtNum(res.matched_alerts_count)}</div></div>
        <div class="kv-item"><div class="kv-k">Side Effects</div><div class="kv-v" style="color:var(--ok);">${escapeHtml(String(res.side_effects || 'none').toUpperCase())}</div></div>
      </div>
      ${matches.length ? `
        <div class="table-wrapper compact" tabindex="0" role="region" aria-label="Dry-Run Simulated Alerts">
          <table>
            <thead><tr><th>Source IP</th><th>Target</th><th class="th-num">Events</th><th>Vectors</th><th>WAF Rules</th></tr></thead>
            <tbody>
              ${matches.map(m => `
                <tr>
                  <td style="white-space:nowrap;"><button type="button" class="drill-link mono" onclick="jumpInvestigate('${escapeHtml(m.source_ip)}')">${escapeHtml(m.source_ip)}</button></td>
                  <td class="mono" style="font-size:11px;">${escapeHtml(m.target || '-')}</td>
                  <td class="td-num"><strong>${fmtNum(m.event_count)}</strong></td>
                  <td style="font-size:11px;">${escapeHtml((m.attack_types || []).join(', '))}</td>
                  <td class="mono" style="font-size:11px;">${escapeHtml((m.waf_rule_ids || []).slice(0, 4).join(', '))}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      ` : '<div class="footnote-box" style="margin-block-start:0;">0 simulated alerts matched within this lookback window and threshold configuration.</div>'}
    `;
  }

  document.getElementById('detDryrunBody').innerHTML = `
    <div class="dryrun-banner">
      <span><strong>READ-ONLY SIMULATION</strong> &mdash; Queries live <span class="mono">filebeat-*</span> without creating alerts, incidents, or WAF blocks.</span>
      <span class="badge ALLOW">ZERO SIDE EFFECTS</span>
    </div>
    <div class="triage-form" style="margin-block-start:0;">
      <div class="triage-grid">
        <div class="triage-field">
          <label for="detDryLookback">Elasticsearch Lookback Window</label>
          <select id="detDryLookback" ${op ? '' : 'disabled'}>
            <option value="15">Last 15 minutes</option>
            <option value="60">Last 1 hour</option>
            <option value="1440">Last 24 hours</option>
            <option value="10080">Last 7 days</option>
            <option value="43200" selected>Last 30 days (43,200m)</option>
          </select>
        </div>
        <div class="triage-field" style="display:flex;flex-direction:column;justify-content:flex-end;">
          <label style="display:flex;align-items:center;gap:6px;text-transform:none;font-size:11.5px;color:var(--text-sec);cursor:pointer;margin:0;padding-block:6px;">
            <input type="checkbox" id="detDryUseOverride" checked ${op ? '' : 'disabled'} style="inline-size:auto;"/>
            Use current Config &amp; Tuning form values
          </label>
        </div>
      </div>
      <div style="display:flex;justify-content:flex-end;">
        <button class="btn sm" type="button" id="detDryRunExecBtn" ${op ? '' : 'disabled'} title="${op ? 'Run read-only Dry-Run simulation' : 'Operator role required (HTTP 403)'}" onclick="runDetectionDryRun()">Execute Dry-Run</button>
      </div>
    </div>
    <div id="detDryRunOutput">${resultsHtml}</div>
  `;
}

function collectRuleFormPayload(rule) {
  const tm = getRuleThresholdMeta(rule);
  const thrVal = parseInt(document.getElementById('detFrmThreshold').value, 10);
  const winVal = parseInt(document.getElementById('detFrmWindow').value, 10);
  const confVal = parseInt(document.getElementById('detFrmConfidence').value, 10);
  const payload = {
    name: document.getElementById('detFrmName').value.trim(),
    enabled: document.getElementById('detFrmEnabled').value === 'true',
    severity: document.getElementById('detFrmSeverity').value,
    confidence: confVal,
    window_minutes: winVal,
    description: document.getElementById('detFrmDesc').value.trim(),
    false_positive_notes: document.getElementById('detFrmFpNotes').value.trim(),
    mitre_attack: {
      tactic: document.getElementById('detFrmMitreTactic').value.trim(),
      technique_id: document.getElementById('detFrmMitreId').value.trim(),
      technique_name: document.getElementById('detFrmMitreName').value.trim(),
    },
  };
  payload[tm.field] = thrVal;
  const cn = document.getElementById('detFrmChangeNote').value.trim();
  if (cn) payload.change_note = cn;
  return payload;
}

async function saveDetectionRule() {
  if (!isOperatorRole()) { showToast('Operator role required (HTTP 403).', 'err'); return; }
  const form = document.getElementById('detEditForm');
  if (form && !form.reportValidity()) return;
  const rules = (detState.config && detState.config.rules) || [];
  const rule = rules.find(r => r.id === detState.selectedRuleId);
  if (!rule) return;

  const btn = document.getElementById('detSaveRuleBtn');
  btn.disabled = true;
  try {
    const payload = collectRuleFormPayload(rule);
    const r = await fetch(`/api/detections/rules/${encodeURIComponent(rule.id)}`, {
      method: 'PUT',
      headers: authHeaders(),
      body: JSON.stringify(payload),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      showToast(`Rule update rejected (HTTP ${r.status}): ${d.detail || 'Validation error'}`, 'err');
      return;
    }
    showToast(`Saved ${rule.id} as Config v${d.config?.version} (previous version archived).`, 'ok');
    await loadDetectionsData(rule.id);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function toggleRuleEnabled(ruleId, enabled, checkboxEl) {
  if (!isOperatorRole()) {
    if (checkboxEl) checkboxEl.checked = !enabled;
    showToast('Operator role required (HTTP 403).', 'err');
    return;
  }
  const r = await fetch(`/api/detections/rules/${encodeURIComponent(ruleId)}`, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify({
      enabled: Boolean(enabled),
      change_note: `${enabled ? 'Enabled' : 'Disabled'} ${ruleId} from Detection Engineering table`,
    }),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) {
    if (checkboxEl) checkboxEl.checked = !enabled;
    showToast(`Toggle rejected (HTTP ${r.status}): ${d.detail || 'Error'}`, 'err');
    return;
  }
  showToast(`${ruleId} ${enabled ? 'enabled' : 'disabled'} (Config v${d.config?.version}).`, 'ok');
  await loadDetectionsData(detState.selectedRuleId);
}

function jumpToDryRunWithForm() {
  selectDetDetailTab('dryrun');
  runDetectionDryRun();
}

async function runDetectionDryRun() {
  if (!isOperatorRole()) { showToast('Operator role required to run Dry-Run (HTTP 403).', 'err'); return; }
  const rules = (detState.config && detState.config.rules) || [];
  const rule = rules.find(r => r.id === detState.selectedRuleId);
  if (!rule) return;

  const btn = document.getElementById('detDryRunExecBtn');
  const lookback = parseInt(document.getElementById('detDryLookback')?.value || '43200', 10);
  const useOverride = Boolean(document.getElementById('detDryUseOverride')?.checked);
  let override = null;
  if (useOverride && document.getElementById('detFrmThreshold')) {
    const p = collectRuleFormPayload(rule);
    delete p.change_note;
    override = p;
  }

  if (btn) { btn.disabled = true; btn.innerText = 'Simulating...'; }
  try {
    const r = await fetch(`/api/detections/rules/${encodeURIComponent(rule.id)}/test`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ lookback_minutes: lookback, override }),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      showToast(`Dry-Run rejected (HTTP ${r.status}): ${d.detail || 'Error'}`, 'err');
      return;
    }
    detState.lastDryRun = d;
    renderDryRunPanel(rule);
    showToast(`Dry-Run complete (${rule.id}): scanned ${fmtNum(d.events_scanned)} events, ${fmtNum(d.matched_alerts_count)} would trigger, side_effects=${d.side_effects}.`, 'ok');
  } finally {
    const b2 = document.getElementById('detDryRunExecBtn');
    if (b2) { b2.disabled = false; b2.innerText = 'Execute Dry-Run'; }
  }
}

function openRollbackModal(version) {
  if (!isOperatorRole()) { showToast('Operator role required for Rollback (HTTP 403).', 'err'); return; }
  const snap = detState.history.find(h => Number(h.version) === Number(version));
  if (!snap) return;
  detState.pendingRollback = snap;
  document.getElementById('rbCurVer').innerText = `v${detState.config?.version || '-'}`;
  document.getElementById('rbTargetVer').innerText = `v${snap.version} (${snap.filename})`;
  document.getElementById('rbTargetEnabled').innerText = `${snap.rules_enabled} / ${snap.rules_total}`;
  document.getElementById('rbTargetActor').innerText = snap.updated_by || 'system';
  document.getElementById('rollbackModal').showModal();
}

async function confirmRollbackVersion() {
  const snap = detState.pendingRollback;
  if (!snap) return;
  const btn = document.getElementById('rbConfirmBtn');
  btn.disabled = true;
  try {
    const r = await fetch(`/api/detections/rules/rollback/${encodeURIComponent(snap.version)}`, {
      method: 'POST',
      headers: authHeaders(),
    });
    const d = await r.json().catch(() => ({}));
    document.getElementById('rollbackModal').close();
    if (!r.ok) {
      showToast(`Rollback rejected (HTTP ${r.status}): ${d.detail || 'Error'}`, 'err');
      return;
    }
    showToast(`Rolled back rules from v${snap.version} into active Config v${d.config?.version}.`, 'ok');
    await loadDetectionsData(detState.selectedRuleId);
  } finally {
    btn.disabled = false;
  }
}

async function runDetectionFromRules() {
  if (!isOperatorRole()) { showToast('Operator role required (HTTP 403).', 'err'); return; }
  const r = await fetch('/api/detections/run?lookback_minutes=10', { method: 'POST', headers: authHeaders() });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) { showToast(`Run Detection rejected (HTTP ${r.status}): ${d.detail || 'Error'}`, 'err'); return; }
  showToast(`Live detection scan completed: ${d.triggered || 0} alert(s) evaluated.`, 'ok');
  await loadDetectionsData(detState.selectedRuleId);
}

function drillDetectionRuleAlerts() {
  if (!detState.selectedRuleId) return;
  openAlertsWithFilters({ range: 'all', status: 'ALL', rule_id: detState.selectedRuleId });
}

function analyzeSelectedRuleWithNova() {
  if (!getApiKey()) { openKeyModal(); return; }
  const rules = (detState.config && detState.config.rules) || [];
  const rule = rules.find(r => r.id === detState.selectedRuleId);
  if (!rule) return;
  const tm = getRuleThresholdMeta(rule);
  openNovaDrawer();
  setNovaContext(`Rule: ${rule.id} (${rule.severity.toUpperCase()}) • ${tm.field}=${tm.val} / ${rule.window_minutes}m`);
  startNewChat(false);
  sendQuickPrompt(`Đánh giá luật phát hiện ${rule.id} (${rule.name}, mức ${rule.severity}, ngưỡng ${tm.field}=${tm.val} trong ${rule.window_minutes} phút, MITRE ${rule.mitre_attack?.technique_id || '-'}): kiểm tra các cảnh báo gần nhất do luật này tạo ra, đánh giá nguy cơ false positive và gợi ý tinh chỉnh ngưỡng tối ưu.`);
}

const DET_TABS = [
  { key: 'config', btn: 'detTabBtnConfig', panel: 'detPanelConfig' },
  { key: 'logic', btn: 'detTabBtnLogic', panel: 'detPanelLogic' },
  { key: 'dryrun', btn: 'detTabBtnDryrun', panel: 'detPanelDryrun' },
  { key: 'history', btn: 'detTabBtnHistory', panel: 'detPanelHistory' },
];

function selectDetDetailTab(key) {
  detState.activeDetailTab = key;
  for (const t of DET_TABS) {
    const isSel = t.key === key;
    const btn = document.getElementById(t.btn);
    const panel = document.getElementById(t.panel);
    btn.setAttribute('aria-selected', isSel ? 'true' : 'false');
    if (isSel) {
      panel.removeAttribute('hidden');
      panel.setAttribute('tabindex', '0');
    } else {
      panel.setAttribute('hidden', 'until-found');
      panel.removeAttribute('tabindex');
    }
  }
}

function handleDetTabKeydown(e) {
  const keys = DET_TABS.map(t => t.key);
  const idx = keys.indexOf(detState.activeDetailTab);
  if (idx < 0) return;
  let next = -1;
  if (e.key === 'ArrowRight') next = (idx + 1) % keys.length;
  else if (e.key === 'ArrowLeft') next = (idx - 1 + keys.length) % keys.length;
  else if (e.key === 'Home') next = 0;
  else if (e.key === 'End') next = keys.length - 1;
  if (next >= 0) {
    e.preventDefault();
    selectDetDetailTab(keys[next]);
    document.getElementById(DET_TABS[next].btn).focus();
  }
}

for (const t of DET_TABS) {
  const p = document.getElementById(t.panel);
  if (p) p.addEventListener('beforematch', () => selectDetDetailTab(t.key));
}

// Non-blocking startup: load Native SOC Overview + Sidebar Health
updateTopbarControls('overview');
loadOverviewData();
refreshSidebarHealth();
setInterval(refreshSidebarHealth, 30000);
</script>
</body>
</html>
'''

siem.exec_command("mkdir -p /opt/soc-platform/app/ui/static")
sftp = siem.open_sftp()
sftp.put(LOCAL_CHARTJS_PATH, "/opt/soc-platform/app/ui/static/chart.umd.min.js")
with sftp.file("/opt/soc-platform/app/api/nova_proxy.py", "w") as f:
    f.write(NOVA_PROXY_PY)
with sftp.file("/opt/soc-platform/app/ui/console.html", "w") as f:
    f.write(CONSOLE_HTML)
with sftp.file("/opt/soc-platform/app/main.py", "w") as f:
    f.write(MAIN_PY)
sftp.close()

cmd = f"""
echo '{SIEM_PASS}' | sudo -S systemctl restart soc-backend
sleep 2
sudo systemctl status soc-backend --no-pager | head -n 12
ls -lh /opt/soc-platform/app/ui/static/chart.umd.min.js
curl -s -o /dev/null -w "STATIC_CHARTJS_HTTP=%{{http_code}} SIZE=%{{size_download}}\\n" http://localhost:8000/static/chart.umd.min.js
curl -s http://localhost:8000/api/health
"""
_, out, err = siem.exec_command(cmd)
print("OUT:\n", out.read().decode())
print("ERR:\n", err.read().decode())
siem.close()
