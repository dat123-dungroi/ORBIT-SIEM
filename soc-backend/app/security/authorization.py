from fastapi import Depends, HTTPException
from app.security.authentication import AuthUser, authenticate

def require_operator(user: AuthUser = Depends(authenticate)) -> AuthUser:
    if user.role not in ("admin", "operator"):
        raise HTTPException(status_code=403, detail="Insufficient permissions for this operation")
    return user

def require_viewer(user: AuthUser = Depends(authenticate)) -> AuthUser:
    return user
