from fastapi import APIRouter, Depends, Query
from app.security.authentication import AuthUser
from app.security.authorization import require_viewer
from app.services.overview_service import get_overview_data

router = APIRouter(prefix="/api/overview", tags=["SOC Overview"])


@router.get("")
def soc_overview(
    range: str = Query(default="24h", pattern="^(15m|1h|24h|7d|30d)$"),
    user: AuthUser = Depends(require_viewer),
):
    return get_overview_data(time_range=range)
