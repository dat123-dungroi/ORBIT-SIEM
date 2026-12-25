import asyncio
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
from app.config import BASE_DIR
from app.services.response_service import cleanup_expired_blocks

LOG_DIR = os.path.join(BASE_DIR, "logs")
os.makedirs(LOG_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler(os.path.join(LOG_DIR, "soc-backend.log")),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger("soc-backend")

UI_HTML_PATH = os.path.join(BASE_DIR, "app", "ui", "console.html")
UI_STATIC_DIR = os.path.join(BASE_DIR, "app", "ui", "static")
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
