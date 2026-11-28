"""Denial Empire — FastAPI application and REST routers for the Instagram panel."""

from __future__ import annotations

import asyncio
import base64
import bcrypt
import hashlib
import hmac
import json
import logging
import os
import re
import stat
import uuid
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from crypto import DATA_DIR, encrypt_session
from instagram import (
    ActionResult,
    ChallengeNeeded,
    IGActionError,
    PendingChallenge,
    account_snapshot,
    drop_pending,
    get_pending,
    load_client,
    login_client,
    map_instagram_error,
    run_action,
    store_pending,
    verify_installed_signatures,
)
from models import (
    ActionLog,
    IGAccount,
    Job,
    SessionLocal,
    User,
    get_db,
    init_db,
    utcnow,
)

logging.basicConfig(level=logging.INFO)
LOGGER = logging.getLogger("igpanel")

STATIC_DIR = Path(__file__).resolve().parent / "static"
COOKIE_NAME = "igpanel_session"
SESSION_TTL_SECONDS = 8 * 60 * 60
SESSION_SECURE = os.getenv("SESSION_SECURE", "0") == "1"


def _secret_key() -> bytes:
    """Load SECRET_KEY from env, or create a private local signing key once."""
    env_value = os.getenv("SECRET_KEY", "").strip()
    if env_value:
        return env_value.encode()
    path = DATA_DIR / "session_secret.key"
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return path.read_bytes().strip()
    secret = base64.urlsafe_b64encode(os.urandom(48))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(secret)
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return secret


SECRET_KEY = _secret_key()


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def make_session_token(user_id: int) -> str:
    """Create an HMAC-signed, expiring cookie value for a website user."""
    exp = int((utcnow() + timedelta(seconds=SESSION_TTL_SECONDS)).timestamp())
    payload = base64.urlsafe_b64encode(
        json.dumps({"u": user_id, "e": exp}, separators=(",", ":")).encode()
    ).decode().rstrip("=")
    signature = hmac.new(SECRET_KEY, payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{signature}"


def read_session_token(token: str | None) -> int | None:
    """Validate a cookie signature and expiry; return the user id or None."""
    if not token or "." not in token:
        return None
    payload, signature = token.rsplit(".", 1)
    expected = hmac.new(SECRET_KEY, payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return None
    try:
        padded = payload + "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode()))
        if int(data["e"]) < int(utcnow().timestamp()):
            return None
        return int(data["u"])
    except (ValueError, KeyError, TypeError):
        return None


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    """Require a valid website session cookie on all API routes."""
    user_id = read_session_token(request.cookies.get(COOKIE_NAME))
    user = db.get(User, user_id) if user_id else None
    if not user:
        raise HTTPException(401, {"error": "unauthorized", "message": "Please log in."})
    return user


def _set_session_cookie(response: Response, user: User) -> None:
    """Attach the signed website session cookie to a response."""
    response.set_cookie(
        COOKIE_NAME,
        make_session_token(user.id),
        httponly=True,
        samesite="lax",
        secure=SESSION_SECURE,
        max_age=SESSION_TTL_SECONDS,
        path="/",
    )


def _not_found() -> HTTPException:
    """Uniform 404 used for missing or non-owned resources."""
    return HTTPException(404, {"error": "not_found", "message": "Not found."})


def _check_password_bytes(password: str) -> None:
    """bcrypt silently truncates past 72 bytes; reject instead."""
    if len(password.encode()) > 72:
        raise HTTPException(
            400, {"error": "invalid_password", "message": "Password exceeds 72 bytes."}
        )


def _owned_account(db: Session, account_id: int, user: User) -> IGAccount:
    """Fetch an Instagram account the user may access; admins may access all."""
    account = db.get(IGAccount, account_id)
    if not account or (not user.is_admin and account.owner_id != user.id):
        raise _not_found()
    return account


def _bootstrap_username() -> str:
    """Panel owner username from PANEL_USERNAME (legacy ADMIN_USERNAME works)."""
    return (os.getenv("PANEL_USERNAME") or os.getenv("ADMIN_USERNAME") or "").strip()


def _bootstrap_password() -> str:
    """Panel owner password from PANEL_PASSWORD (legacy ADMIN_PASSWORD works)."""
    return os.getenv("PANEL_PASSWORD") or os.getenv("ADMIN_PASSWORD") or ""


def bootstrap_admin() -> None:
    """Create the first panel account from PANEL_USERNAME / PANEL_PASSWORD."""
    username = _bootstrap_username()
    password = _bootstrap_password()
    if not username or not password:
        return
    if len(password.encode()) > 72:
        raise RuntimeError("PANEL_PASSWORD must be at most 72 bytes (bcrypt limit).")
    with SessionLocal() as db:
        if db.query(User).filter_by(username=username).first():
            return
        db.add(
            User(
                username=username,
                password_hash=bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode(),
                is_admin=True,
            )
        )
        db.commit()
    LOGGER.info("Bootstrap panel account created: %s", username)


# ---------------------------------------------------------------------------
# Request / response schemas
# ---------------------------------------------------------------------------


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=1, max_length=200)


class RegisterIn(BaseModel):
    username: str = Field(min_length=3, max_length=150)
    password: str = Field(min_length=8, max_length=200)


class AccountIn(BaseModel):
    username: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=1, max_length=200)
    proxy: str | None = None
    verification_code: str | None = None


class ChallengeIn(BaseModel):
    code: str = Field(min_length=1, max_length=32)


class ReloginIn(BaseModel):
    password: str = Field(min_length=1, max_length=200)
    verification_code: str | None = None


class LimitsIn(BaseModel):
    daily_like_limit: int = Field(ge=0, le=100000)
    daily_comment_limit: int = Field(ge=0, le=100000)
    daily_follow_limit: int = Field(ge=0, le=100000)


class ActionIn(BaseModel):
    target: str | None = None
    text: str | None = None
    poll_id: str | None = None
    vote: int | None = None


class JobIn(BaseModel):
    account_id: int
    action: str
    targets: list[str] = Field(min_length=1, max_length=500)
    text: str | None = None
    poll_id: str | None = None
    vote: int | None = None


ACTION_NAMES = {
    "like_post", "unlike_post", "comment", "follow", "unfollow",
    "story_like", "story_unlike", "story_poll_vote", "get_user_info", "get_user_stories",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _validate_proxy(proxy: str | None) -> str | None:
    """Validate an HTTP/SOCKS5 proxy DSN without echoing credentials."""
    if proxy is None or not proxy.strip():
        return None
    value = proxy.strip()
    if "://" not in value or value.split("://", 1)[0].lower() not in {
        "http", "https", "socks5", "socks5h"
    }:
        raise HTTPException(400, {"error": "invalid_proxy", "message": "Use http:// or socks5:// proxy URLs."})
    return value


def _account_dict(account: IGAccount) -> dict[str, Any]:
    """Public account representation; never includes the encrypted session."""
    return {
        "id": account.id,
        "username": account.username,
        "user_id": account.user_id,
        "owner": account.owner.username if account.owner else None,
        "proxy": account.proxy,
        "verification_mode": account.verification_mode,
        "delay_min": account.delay_min,
        "delay_max": account.delay_max,
        "status": account.status,
        "created_at": account.created_at.isoformat() if account.created_at else None,
        "last_used": account.last_used.isoformat() if account.last_used else None,
        "daily": {
            "date": account.counter_date,
            "likes": account.like_count,
            "comments": account.comment_count,
            "follows": account.follow_count,
            "limits": {
                "likes": account.daily_like_limit,
                "comments": account.daily_comment_limit,
                "follows": account.daily_follow_limit,
            },
        },
    }


def _error_response(exc: IGActionError) -> HTTPException:
    """Convert a structured wrapper error into an HTTPException."""
    return HTTPException(exc.status_code, exc.as_dict())


def _save_login(
    db: Session, username: str, proxy: str | None, client: Any, owner_id: int
) -> IGAccount:
    """Persist an encrypted session after a successful login."""
    existing = db.query(IGAccount).filter_by(username=username).first()
    if existing:
        account = existing
    else:
        account = IGAccount(username=username, owner_id=owner_id)
        db.add(account)
    account.enc_settings = encrypt_session(client.get_settings())
    account.user_id = str(client.user_id) if client.user_id else None
    account.proxy = proxy
    account.verification_mode = "manual"
    account.delay_min = _env_int("DEFAULT_DELAY_MIN", 2)
    account.delay_max = _env_int("DEFAULT_DELAY_MAX", 8)
    account.status = "active"
    account.last_used = utcnow()
    db.commit()
    db.refresh(account)
    return account


def _login_or_challenge(
    pending: PendingChallenge, db: Session
) -> IGAccount | JSONResponse:
    """Run a login attempt with a pending challenge code, or ask for one."""
    try:
        client = login_client(
            username=pending.username,
            password=pending.password,
            proxy=pending.proxy,
            verification_code=pending.code or "",
            settings=pending.settings,
            code_getter=lambda: pending.code or "",
            delays=pending.delays,
        )
    except ChallengeNeeded as exc:
        pending.settings = exc.settings
        pending.attempts += 1
        if pending.attempts > 5:
            drop_pending(pending.id)
            raise HTTPException(429, {
                "error": "too_many_challenge_attempts",
                "message": "Too many verification attempts. Start the login again.",
            })
        return JSONResponse(
            status_code=202,
            content={
                "status": "challenge_required",
                "challenge_id": pending.id,
                "message": "Enter the verification code sent to your email or phone.",
                "hint": "POST /api/accounts/challenge/{challenge_id} with {\"code\": \"123456\"}",
            },
        )
    except Exception as exc:
        mapped = map_instagram_error(exc)
        drop_pending(pending.id)
        raise _error_response(mapped)

    try:
        if pending.account_id:
            account = db.get(IGAccount, pending.account_id)
            if not account:
                raise HTTPException(404, {"error": "not_found", "message": "Account no longer exists."})
            account.enc_settings = encrypt_session(client.get_settings())
            account.user_id = str(client.user_id) if client.user_id else None
            account.proxy = pending.proxy
            account.status = "active"
            account.last_used = utcnow()
            db.commit()
            db.refresh(account)
        else:
            account = _save_login(
                db, pending.username, pending.proxy, client, pending.owner_id
            )
        return _account_dict(account)
    finally:
        drop_pending(pending.id)


# ---------------------------------------------------------------------------
# Job queue (lightweight asyncio worker, sequential per app process)
# ---------------------------------------------------------------------------

job_queue: asyncio.Queue | None = None


async def _process_job(job_id: str) -> None:
    """Process queued targets sequentially with the account's delay_range."""
    with SessionLocal() as db:
        job = db.get(Job, job_id)
        if not job:
            return
        job.status = "running"
        job.updated_at = utcnow()
        db.commit()
        action = job.action
        account_id = job.account_id
        targets = json.loads(job.targets_json)
        params = json.loads(job.params_json)

    for target in targets:
        with SessionLocal() as db:
            account = db.get(IGAccount, account_id)
            snapshot = account_snapshot(account) if account else None
        if snapshot is None:
            result = ActionResult(False, error={"error": "account_missing", "message": "Account was deleted."}, http_status=404)
        else:
            result = await asyncio.to_thread(run_action, snapshot, action, target=target, **params)
        with SessionLocal() as db:
            job = db.get(Job, job_id)
            if not job:
                return
            job.processed += 1
            job.succeeded += 1 if result.ok else 0
            job.failed += 0 if result.ok else 1
            job.last_error = None if result.ok else str((result.error or {}).get("error", "error"))
            job.updated_at = utcnow()
            db.commit()

    with SessionLocal() as db:
        job = db.get(Job, job_id)
        if job:
            job.status = "done" if job.failed == 0 else "failed"
            job.updated_at = utcnow()
            db.commit()


async def _job_worker() -> None:
    """Consume job ids from the in-process asyncio queue forever."""
    assert job_queue is not None
    while True:
        job_id = await job_queue.get()
        try:
            await _process_job(job_id)
        except Exception:
            LOGGER.exception("Bulk job failed (%s)", job_id)
        finally:
            job_queue.task_done()


def _job_dict(job: Job) -> dict[str, Any]:
    """Public job representation."""
    return {
        "id": job.id,
        "account_id": job.account_id,
        "action": job.action,
        "status": job.status,
        "total": job.total,
        "processed": job.processed,
        "succeeded": job.succeeded,
        "failed": job.failed,
        "last_error": job.last_error,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "updated_at": job.updated_at.isoformat() if job.updated_at else None,
    }


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize the database, verify signatures and start the job worker."""
    global job_queue
    init_db()
    bootstrap_admin()
    verify_installed_signatures()
    job_queue = asyncio.Queue()
    worker = asyncio.create_task(_job_worker())
    try:
        yield
    finally:
        worker.cancel()
        try:
            await worker
        except asyncio.CancelledError:
            pass


app = FastAPI(title="Denial Empire — Instagram Multi-Account Panel", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

auth_router = APIRouter(prefix="/api/auth", tags=["auth"])
api = APIRouter(prefix="/api", dependencies=[Depends(current_user)])


# ---------------------------------------------------------------------------
# Website auth endpoints
# ---------------------------------------------------------------------------


@auth_router.post("/register")
def register(body: RegisterIn, response: Response, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Publicly register a website user and sign them in immediately."""
    username = body.username.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,150}", username):
        raise HTTPException(
            400,
            {
                "error": "invalid_username",
                "message": "Use 3–150 letters, numbers, dots, dashes or underscores.",
            },
        )
    _check_password_bytes(body.password)
    reserved = _bootstrap_username().lower()
    if reserved and username.lower() == reserved:
        raise HTTPException(
            409, {"error": "username_taken", "message": "That username is reserved."}
        )
    if db.query(User).filter_by(username=username).first():
        raise HTTPException(
            409, {"error": "username_taken", "message": "That username is taken."}
        )
    user = User(
        username=username,
        password_hash=bcrypt.hashpw(body.password.encode(), bcrypt.gensalt()).decode(),
        is_admin=False,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            409, {"error": "username_taken", "message": "That username is taken."}
        )
    db.refresh(user)
    _set_session_cookie(response, user)
    return {"ok": True, "username": user.username, "is_admin": user.is_admin}


@auth_router.post("/login")
def login(body: LoginIn, response: Response, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Log in to this web panel and set a signed, HttpOnly session cookie."""
    user = db.query(User).filter_by(username=body.username.strip()).first()
    valid = bool(
        user
        and len(body.password.encode()) <= 72
        and bcrypt.checkpw(body.password.encode(), user.password_hash.encode())
    )
    if not valid:
        raise HTTPException(401, {"error": "unauthorized", "message": "Invalid username or password."})
    _set_session_cookie(response, user)
    return {"ok": True, "username": user.username, "is_admin": user.is_admin}


@auth_router.post("/logout")
def logout(response: Response) -> dict[str, bool]:
    """Clear the website session cookie."""
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"ok": True}


@auth_router.get("/me")
def me(user: User = Depends(current_user)) -> dict[str, Any]:
    """Return the currently logged-in website user."""
    return {"username": user.username, "is_admin": user.is_admin}


# ---------------------------------------------------------------------------
# Account endpoints
# ---------------------------------------------------------------------------


@api.post("/accounts")
def add_account(
    body: AccountIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> Any:
    """Add an Instagram account: log in once, then store only an encrypted session."""
    _check_password_bytes(body.password)
    if db.query(IGAccount).filter_by(username=body.username).first():
        raise HTTPException(409, {"error": "account_exists", "message": "Account already configured."})
    proxy = _validate_proxy(body.proxy)
    pending = PendingChallenge(
        id=str(uuid.uuid4()),
        username=body.username,
        password=body.password,
        proxy=proxy,
        owner_id=user.id,
        delays=(_env_int("DEFAULT_DELAY_MIN", 2), _env_int("DEFAULT_DELAY_MAX", 8)),
    )
    if body.verification_code:
        pending.code = body.verification_code.strip()
    store_pending(pending)
    return _login_or_challenge(pending, db)


@api.post("/accounts/challenge/{challenge_id}")
def submit_challenge(
    challenge_id: str,
    body: ChallengeIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> Any:
    """Submit an email/SMS verification code for a pending Instagram login."""
    pending = get_pending(challenge_id)
    if not pending:
        raise HTTPException(410, {"error": "challenge_expired", "message": "Challenge expired; start again."})
    if not user.is_admin and pending.owner_id != user.id:
        raise _not_found()
    pending.code = body.code.strip()
    return _login_or_challenge(pending, db)


@api.get("/accounts")
def list_accounts(
    user: User = Depends(current_user), db: Session = Depends(get_db)
) -> list[dict[str, Any]]:
    """List accounts owned by the user; admins see every account."""
    query = db.query(IGAccount)
    if not user.is_admin:
        query = query.filter(IGAccount.owner_id == user.id)
    return [_account_dict(a) for a in query.order_by(IGAccount.id).all()]


@api.post("/accounts/{account_id}/switch")
def switch_account(
    account_id: int,
    response: Response,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Mark an account as the active one in this browser's UI state."""
    account = _owned_account(db, account_id, user)
    response.set_cookie(
        "igpanel_active_account",
        str(account.id),
        httponly=True,
        samesite="lax",
        secure=SESSION_SECURE,
    )
    return {"ok": True, "active_account": account.id}


@api.post("/accounts/{account_id}/refresh")
def refresh_account(
    account_id: int,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Validate and refresh a stored session, re-encrypting it afterwards."""
    account = _owned_account(db, account_id, user)
    try:
        client = load_client(account_snapshot(account))
        client.account_info()
        account.enc_settings = encrypt_session(client.get_settings())
        account.user_id = str(client.user_id) if client.user_id else account.user_id
        account.last_used = utcnow()
        account.status = "active"
        db.commit()
    except Exception as exc:
        mapped = map_instagram_error(exc)
        if mapped.code == "login_required":
            account.status = "expired"
            db.commit()
        raise _error_response(mapped)
    return {"ok": True, "account": _account_dict(account)}


@api.post("/accounts/{account_id}/relogin")
def relogin_account(
    account_id: int,
    body: ReloginIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> Any:
    """Re-login an expired account with its password, preserving device/proxy."""
    account = _owned_account(db, account_id, user)
    _check_password_bytes(body.password)
    pending = PendingChallenge(
        id=str(uuid.uuid4()),
        username=account.username,
        password=body.password,
        proxy=account.proxy,
        account_id=account.id,
        owner_id=account.owner_id or user.id,
        delays=(account.delay_min, account.delay_max),
        settings=load_client(account_snapshot(account)).get_settings(),
    )
    if body.verification_code:
        pending.code = body.verification_code.strip()
    store_pending(pending)
    return _login_or_challenge(pending, db)


@api.patch("/accounts/{account_id}/limits")
def update_limits(
    account_id: int,
    body: LimitsIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Update an account's configurable daily like/comment/follow limits."""
    account = _owned_account(db, account_id, user)
    account.daily_like_limit = body.daily_like_limit
    account.daily_comment_limit = body.daily_comment_limit
    account.daily_follow_limit = body.daily_follow_limit
    db.commit()
    return {"ok": True, "account": _account_dict(account)}


@api.delete("/accounts/{account_id}")
def delete_account(
    account_id: int,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    """Delete an account and its local logs/jobs (does not touch Instagram)."""
    account = _owned_account(db, account_id, user)
    db.query(ActionLog).filter_by(account_id=account.id).delete()
    db.query(Job).filter_by(account_id=account.id).delete()
    db.delete(account)
    db.commit()
    return {"ok": True}


# ---------------------------------------------------------------------------
# Single actions and history
# ---------------------------------------------------------------------------


@api.post("/accounts/{account_id}/actions/{action}")
def perform_action(
    account_id: int,
    action: str,
    body: ActionIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Run one instagrapi action and return a structured JSON result."""
    if action not in ACTION_NAMES:
        raise HTTPException(400, {"error": "unknown_action", "message": "Unsupported action."})
    account = _owned_account(db, account_id, user)
    params = {
        "target": body.target,
        "text": body.text,
        "poll_id": body.poll_id,
        "vote": body.vote,
    }
    result = run_action(account_snapshot(account), action, db=db, **params)
    if not result.ok:
        raise HTTPException(result.http_status, result.error or {"error": "unknown_error"})
    return result.as_dict()


@api.get("/actions")
def action_history(
    account_id: int | None = Query(default=None),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """Return recent action logs for the user's accounts; admins see all."""
    query = db.query(ActionLog).join(IGAccount, ActionLog.account_id == IGAccount.id)
    if not user.is_admin:
        query = query.filter(IGAccount.owner_id == user.id)
    if account_id is not None:
        query = query.filter(ActionLog.account_id == account_id)
    rows = query.order_by(ActionLog.id.desc()).limit(200).all()
    return [
        {
            "id": row.id,
            "account_id": row.account_id,
            "action": row.action,
            "target_id": row.target_id,
            "status": row.status,
            "error_code": row.error_code,
            "created_at": row.created_at.isoformat() if row.created_at else None,
        }
        for row in rows
    ]


# ---------------------------------------------------------------------------
# Bulk jobs
# ---------------------------------------------------------------------------


def _owned_job(db: Session, job_id: str, user: User) -> Job:
    """Fetch a job whose account the user may access; admins may access all."""
    query = db.query(Job).join(IGAccount, Job.account_id == IGAccount.id).filter(Job.id == job_id)
    if not user.is_admin:
        query = query.filter(IGAccount.owner_id == user.id)
    job = query.first()
    if not job:
        raise _not_found()
    return job


@api.post("/jobs")
def create_job(
    body: JobIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Enqueue a bulk action over many targets for sequential processing."""
    if body.action not in ACTION_NAMES:
        raise HTTPException(400, {"error": "unknown_action", "message": "Unsupported action."})
    account = _owned_account(db, body.account_id, user)
    job_id = str(uuid.uuid4())
    params = {"text": body.text, "poll_id": body.poll_id, "vote": body.vote}
    job = Job(
        id=job_id,
        account_id=account.id,
        action=body.action,
        targets_json=json.dumps(body.targets),
        params_json=json.dumps(params),
        status="queued",
        total=len(body.targets),
    )
    db.add(job)
    db.commit()
    assert job_queue is not None
    job_queue.put_nowait(job_id)
    return JSONResponse(status_code=202, content=_job_dict(job))


@api.get("/jobs")
def list_jobs(
    user: User = Depends(current_user), db: Session = Depends(get_db)
) -> list[dict[str, Any]]:
    """List recent bulk jobs for the user's accounts; admins see all."""
    query = db.query(Job).join(IGAccount, Job.account_id == IGAccount.id)
    if not user.is_admin:
        query = query.filter(IGAccount.owner_id == user.id)
    rows = query.order_by(Job.created_at.desc()).limit(50).all()
    return [_job_dict(j) for j in rows]


@api.get("/jobs/{job_id}")
def get_job(
    job_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Get the current status/progress of a bulk job."""
    return _job_dict(_owned_job(db, job_id, user))


@api.get("/actions/status/{job_id}")
def job_status(
    job_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Alias for GET /api/jobs/{job_id} used by the dashboard poller."""
    return _job_dict(_owned_job(db, job_id, user))


app.include_router(auth_router)
app.include_router(api)


@app.get("/health", include_in_schema=False)
def health() -> dict[str, bool]:
    """Lightweight health check for Render, Cloudflare and uptime monitors."""
    return {"ok": True}


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    """Serve the single-page dashboard (HTML + Alpine.js + Tailwind)."""
    return FileResponse(STATIC_DIR / "index.html")
