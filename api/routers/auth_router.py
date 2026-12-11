"""Auth and User Management Routes (Phase 2B)."""

from datetime import datetime, timezone
import sqlite3
from typing import List
from fastapi import APIRouter, Depends, Request, Response

from api.auth import (
    ApiError,
    authenticate_user,
    check_login_throttle,
    clear_login_failures,
    create_access_token,
    ensure_users_table,
    hash_password,
    record_login_failure,
    require_admin,
    require_csrf_header,
    require_viewer,
)
from api.schemas import LoginRequest, UserCreateRequest, UserOut, UserPatchRequest
from modules.audit_log import get_connection

router = APIRouter(tags=["auth"])


@router.post(
    "/api/auth/login",
    response_model=UserOut,
    summary="Authenticate user and set signed JWT cookie",
)
def login(body: LoginRequest, request: Request, response: Response) -> UserOut:
    settings = request.app.state.settings
    client_ip = request.client.host if request.client else "unknown"

    check_login_throttle(client_ip, body.username)
    user = authenticate_user(settings.db_path, body.username, body.password)
    if user is None:
        record_login_failure(client_ip, body.username)
        raise ApiError(401, "INVALID_CREDENTIALS", "Invalid username or password.")

    clear_login_failures(client_ip, body.username)
    token = create_access_token(user, settings)
    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.jwt_expire_hours * 3600,
        path="/",
    )
    return UserOut(**user)


@router.post(
    "/api/auth/logout",
    response_model=dict,
    summary="Clear authentication cookie",
    dependencies=[Depends(require_csrf_header)],
)
def logout(request: Request, response: Response) -> dict:
    settings = request.app.state.settings
    response.delete_cookie(key=settings.cookie_name, path="/")
    return {"logged_out": True}


@router.get(
    "/api/auth/me",
    response_model=UserOut,
    summary="Return currently authenticated user",
)
def me(user: dict = Depends(require_viewer)) -> UserOut:
    return UserOut(**user)


@router.get(
    "/api/users",
    response_model=List[UserOut],
    summary="List all users (ADMIN)",
)
def list_users(request: Request, _: dict = Depends(require_admin)) -> List[UserOut]:
    settings = request.app.state.settings
    with get_connection(settings.db_path) as conn:
        conn.row_factory = sqlite3.Row
        ensure_users_table(conn)
        rows = conn.execute(
            "SELECT id, username, role, created_at, disabled FROM users ORDER BY id ASC"
        ).fetchall()
    return [
        UserOut(
            id=int(r["id"]),
            username=r["username"],
            role=r["role"],
            created_at=r["created_at"],
            disabled=bool(r["disabled"]),
        )
        for r in rows
    ]


@router.post(
    "/api/users",
    response_model=UserOut,
    status_code=201,
    summary="Create a new user (ADMIN)",
    dependencies=[Depends(require_csrf_header)],
)
def create_user(
    body: UserCreateRequest,
    request: Request,
    _: dict = Depends(require_admin),
) -> UserOut:
    settings = request.app.state.settings
    now_utc = datetime.now(timezone.utc).isoformat()
    with get_connection(settings.db_path) as conn:
        conn.row_factory = sqlite3.Row
        ensure_users_table(conn)
        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?", (body.username,)
        ).fetchone()
        if existing is not None:
            raise ApiError(409, "USERNAME_EXISTS", f"User '{body.username}' already exists.")
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO users (username, password_hash, role, created_at, disabled)
            VALUES (?, ?, ?, ?, 0)
            """,
            (body.username, hash_password(body.password), body.role, now_utc),
        )
        uid = int(cur.lastrowid)
        conn.commit()
    return UserOut(
        id=uid,
        username=body.username,
        role=body.role,
        created_at=now_utc,
        disabled=False,
    )


@router.patch(
    "/api/users/{user_id}",
    response_model=UserOut,
    summary="Update user role, password, or disabled flag (ADMIN)",
    dependencies=[Depends(require_csrf_header)],
)
def patch_user(
    user_id: int,
    body: UserPatchRequest,
    request: Request,
    _: dict = Depends(require_admin),
) -> UserOut:
    settings = request.app.state.settings
    with get_connection(settings.db_path) as conn:
        conn.row_factory = sqlite3.Row
        ensure_users_table(conn)
        row = conn.execute(
            "SELECT id, username, password_hash, role, created_at, disabled FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if row is None:
            raise ApiError(404, "USER_NOT_FOUND", f"User id={user_id} not found.")
        new_role = body.role if body.role is not None else row["role"]
        new_disabled = (1 if body.disabled else 0) if body.disabled is not None else int(row["disabled"])
        if row["role"] == "ADMIN" and int(row["disabled"]) == 0 and (new_role != "ADMIN" or new_disabled == 1):
            other_admins = conn.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'ADMIN' AND disabled = 0 AND id != ?",
                (user_id,),
            ).fetchone()[0]
            if int(other_admins) == 0:
                raise ApiError(
                    422,
                    "LAST_ADMIN_GUARD",
                    "Cannot disable or demote the last active admin.",
                )
        new_hash = hash_password(body.password) if body.password is not None else row["password_hash"]
        conn.execute(
            "UPDATE users SET role = ?, disabled = ?, password_hash = ? WHERE id = ?",
            (new_role, new_disabled, new_hash, user_id),
        )
        conn.commit()
        return UserOut(
            id=int(row["id"]),
            username=row["username"],
            role=new_role,
            created_at=row["created_at"],
            disabled=bool(new_disabled),
        )
