from typing import Optional
from fastapi import APIRouter, Depends, Query
from app.security.authentication import AuthUser
from app.security.authorization import require_viewer
from app.services.event_service import search_events, get_event_detail

router = APIRouter(prefix="/api/events", tags=["Event Explorer"])


@router.get("")
def list_events(
    range: str = Query(default="24h", pattern="^(15m|1h|24h|7d|30d|all)$"),
    from_iso: Optional[str] = Query(default=None),
    to_iso: Optional[str] = Query(default=None),
    source_ip: Optional[str] = Query(default=None, max_length=64),
    status_code: Optional[int] = Query(default=None, ge=100, le=599),
    rule_id: Optional[str] = Query(default=None, max_length=64),
    action: Optional[str] = Query(default=None, max_length=16),
    dataset: str = Query(default="canonical", pattern=r"^(canonical|all|waf\.modsecurity|waf\.nginx_access|waf\.nginx_error)$"),
    domain: Optional[str] = Query(default=None, max_length=255),
    attack_type: Optional[str] = Query(default=None, max_length=120),
    q: Optional[str] = Query(default=None, max_length=200),
    sort: str = Query(default="desc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1, le=1000),
    page_size: int = Query(default=25, ge=10, le=100),
    user: AuthUser = Depends(require_viewer),
):
    return search_events(
        time_range=range,
        from_iso=from_iso,
        to_iso=to_iso,
        source_ip=source_ip,
        status_code=status_code,
        rule_id=rule_id,
        action=action,
        dataset=dataset,
        domain=domain,
        attack_type=attack_type,
        q=q,
        sort=sort,
        page=page,
        page_size=page_size,
    )


@router.get("/{event_id}")
def read_event_detail(
    event_id: str,
    user: AuthUser = Depends(require_viewer),
):
    return get_event_detail(event_id)
