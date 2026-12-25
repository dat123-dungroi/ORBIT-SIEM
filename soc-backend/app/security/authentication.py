import hmac
from fastapi import Header, HTTPException, Security
from fastapi.security import APIKeyHeader
from app.config import settings

api_key_header = APIKeyHeader(name="X-SOC-API-Key", auto_error=False)

class AuthUser:
    def __init__(self, username: str, role: str):
        self.username = username
        self.role = role

def authenticate(
    x_soc_api_key: str = Security(api_key_header),
    authorization: str = Header(default=None),
) -> AuthUser:
    token = x_soc_api_key
    if not token and authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()

    if not token:
        raise HTTPException(status_code=401, detail="Missing authentication token")

    if settings.SOC_API_KEY and hmac.compare_digest(token, settings.SOC_API_KEY):
        return AuthUser(username="soc-operator", role="admin")
    if settings.SOC_READONLY_KEY and hmac.compare_digest(token, settings.SOC_READONLY_KEY):
        return AuthUser(username="soc-viewer", role="readonly")

    raise HTTPException(status_code=401, detail="Invalid API key")
