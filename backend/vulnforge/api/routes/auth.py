from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, cast

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

from vulnforge.config import Settings, get_settings
from vulnforge.db.client import get_db
from vulnforge.db.repositories import write_audit_log
from vulnforge.security.passwords import verify_password
from vulnforge.security.rbac import get_current_user_claims, require_roles
from vulnforge.security.tokens import create_access_token

router = APIRouter(prefix="/auth", tags=["auth"])


class _RateLimiter:
    def __init__(self) -> None:
        self.events: dict[str, list[datetime]] = {}
        self.max_events = 5
        self.window = 60

    def allow(self, key: str, max_events: int) -> bool:
        self.max_events = max_events
        now = datetime.now(UTC)
        cutoff = now - timedelta(seconds=self.window)
        kept = [t for t in self.events.get(key, []) if t > cutoff]
        if len(kept) >= max_events:
            self.events[key] = kept
            return False
        kept.append(now)
        self.events[key] = kept
        return True


_limiter = _RateLimiter()


def reset_login_limiter() -> None:
    _limiter.events.clear()


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)


@router.post("/login")
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    ip = request.client.host if request.client else None
    if not _limiter.allow(ip or "unknown", settings.rate_limit_login_per_minute):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Too many login attempts"
        )
    db = get_db(settings)
    user = await db.users.find_one({"username": payload.username})
    now = datetime.now(UTC)
    generic = HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    if not user or not user.get("active", False):
        await write_audit_log(
            db, actor=payload.username, action="login", target="self", result="failure", ip=ip
        )
        raise generic
    locked_until = user.get("locked_until")
    if isinstance(locked_until, datetime):
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=UTC)
        if locked_until > now:
            await write_audit_log(
                db, actor=payload.username, action="login", target="self", result="locked", ip=ip
            )
            raise generic
    if not verify_password(str(user["password_hash"]), payload.password):
        failed = int(cast(int | float | str | None, user.get("failed_logins", 0)) or 0) + 1
        update: dict[str, Any] = {"$set": {"failed_logins": failed}}
        if failed >= 5:
            update["$set"]["locked_until"] = now + timedelta(minutes=15)
            update["$set"]["failed_logins"] = 0
        user_filter = (
            {"_id": user["_id"]} if user.get("_id") is not None else {"username": user["username"]}
        )
        await db.users.update_one(user_filter, update)
        await write_audit_log(
            db, actor=payload.username, action="login", target="self", result="failure", ip=ip
        )
        raise generic
    user_filter = (
        {"_id": user["_id"]} if user.get("_id") is not None else {"username": user["username"]}
    )
    await db.users.update_one(user_filter, {"$set": {"failed_logins": 0, "locked_until": None}})
    token = create_access_token(
        subject=str(user["username"]),
        role=str(user["role"]),
        secret=settings.jwt_secret,
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        lifetime_hours=settings.jwt_lifetime_hours,
    )
    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,
        max_age=settings.jwt_lifetime_hours * 3600,
        path="/",
    )
    await write_audit_log(
        db, actor=str(user["username"]), action="login", target="self", result="success", ip=ip
    )
    return {"ok": True, "user": {"username": user["username"], "role": user["role"]}}


@router.post("/logout")
async def logout(
    request: Request, response: Response, settings: Annotated[Settings, Depends(get_settings)]
) -> dict[str, bool]:
    user = get_current_user_claims(request)
    response.delete_cookie(key=settings.cookie_name, path="/")
    if user:
        db = get_db(settings)
        ip = request.client.host if request.client else None
        await write_audit_log(
            db, actor=str(user.get("sub")), action="logout", target="self", result="success", ip=ip
        )
    return {"ok": True}


@router.get("/me")
async def me(
    user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
) -> dict[str, Any]:
    return {"username": user["sub"], "role": user["role"]}
