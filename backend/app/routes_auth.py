from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from .db import audit, connect, utcnow
from .schemas import LoginRequest, PasswordChangeRequest
from .security import (
    clear_session_cookie,
    create_session,
    destroy_session,
    get_user_by_username,
    hash_password,
    login_rate_limiter,
    require_user,
    require_write_request,
    set_session_cookie,
    verify_password,
)
from .config import settings

router = APIRouter(prefix="/api/auth", tags=["auth"])


def public_user(user: dict) -> dict:
    return {
        "id": user["id"],
        "username": user["username"],
        "display_name": user.get("display_name", ""),
        "must_change_password": bool(user.get("must_change_password", 0)),
    }


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response, _: None = Depends(require_write_request)):
    ip = request.client.host if request.client else "unknown"
    key = ip + "|" + payload.username.lower()
    login_rate_limiter.check(key)
    user = get_user_by_username(payload.username)
    if not user or not verify_password(payload.password, user["password_hash"]):
        login_rate_limiter.failure(key)
        audit(payload.username, "auth.login", "failure", detail="Authentification refusée")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Identifiants invalides")
    login_rate_limiter.success(key)
    token, expires = create_session(int(user["id"]), request)
    set_session_cookie(response, token, expires)
    audit(user["username"], "auth.login", "success", detail="Connexion au tableau de bord")
    return {"user": public_user(user)}


@router.post("/logout")
def logout(request: Request, response: Response, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    destroy_session(request.cookies.get(settings.session_cookie))
    clear_session_cookie(response)
    audit(user["username"], "auth.logout", "success", detail="Déconnexion")
    return {"ok": True}


@router.get("/me")
def me(user: dict = Depends(require_user)):
    return {"user": public_user(user)}


@router.post("/change-password")
def change_password(payload: PasswordChangeRequest, request: Request, response: Response, user: dict = Depends(require_user), _: None = Depends(require_write_request)):
    if not verify_password(payload.current_password, user["password_hash"]):
        audit(user["username"], "auth.change_password", "failure", detail="Mot de passe actuel incorrect")
        raise HTTPException(status_code=400, detail="Mot de passe actuel incorrect")
    new_hash = hash_password(payload.new_password)
    now = utcnow()
    with connect() as conn:
        conn.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 0, updated_at = ? WHERE id = ?",
            (new_hash, now, user["id"]),
        )
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
        conn.commit()
    token, expires = create_session(int(user["id"]), request)
    set_session_cookie(response, token, expires)
    audit(user["username"], "auth.change_password", "success", detail="Mot de passe modifié")
    return {"ok": True}
