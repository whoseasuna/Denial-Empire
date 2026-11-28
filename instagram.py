"""instagrapi wrapper: login/challenge handling, session loading and run_action.

Only instagrapi talks to Instagram in this application. Sessions are stored as
an encrypted JSON blob produced by ``Client.get_settings()`` (the in-memory
equivalent of ``dump_settings()``); ``Client.set_settings()`` (equivalent of
``load_settings()``) restores them. No password or verification code is ever
persisted or logged.
"""

from __future__ import annotations

import contextlib
import inspect
import io
import logging
import random
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

from instagrapi import Client
from instagrapi.exceptions import (
    BadCredentials,
    ChallengeRequired,
    ClientError,
    LoginRequired,
    PleaseWaitFewMinutes,
    RateLimitError,
    ReloginAttemptExceeded,
    TwoFactorRequired,
)

from crypto import decrypt_session
from models import ActionLog, IGAccount, SessionLocal, utcnow

LOGGER = logging.getLogger("igpanel.instagram")

# instagrapi prints entered verification codes in its challenge helpers. Keep
# those prints (and any other library chatter) away from stdout during login.
_SENSITIVE_RE = re.compile(
    r"(?i)\b(password|verification_code|code|challenge_code|cookie|token|settings|fernet)\b\s*[:=]\s*\S+"
)


class RedactingFilter(logging.Filter):
    """Strip secret-looking key/value pairs from any log record."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        redacted = _SENSITIVE_RE.sub(r"\1=[REDACTED]", message)
        if redacted != message:
            record.msg, record.args = redacted, ()
        return True


def configure_logging() -> None:
    """Install redaction on our logger and quiet instagrapi's own logging."""
    for target in (LOGGER, logging.getLogger("igpanel"), logging.getLogger("instagrapi")):
        if not any(isinstance(f, RedactingFilter) for f in target.filters):
            target.addFilter(RedactingFilter())
    ig_logger = logging.getLogger("instagrapi")
    ig_logger.setLevel(logging.ERROR)
    ig_logger.propagate = False


configure_logging()

_LOGIN_PRINT_LOCK = threading.RLock()


@contextlib.contextmanager
def quiet_instagram():
    """Serialize logins and suppress library stdout (it can echo codes)."""
    with _LOGIN_PRINT_LOCK, contextlib.redirect_stdout(io.StringIO()):
        yield


# ---------------------------------------------------------------------------
# Runtime verification of instagrapi method signatures
# ---------------------------------------------------------------------------

# Required parameters (excluding ``self``) of the methods this app calls.
EXPECTED_SIGNATURES: dict[str, tuple[str, ...]] = {
    "login": ("username", "password"),
    "get_settings": (),
    "set_settings": ("settings",),
    "challenge_resolve": ("last_json",),
    "media_like": ("media_id",),
    "media_unlike": ("media_id",),
    "media_comment": ("media_id", "text"),
    "user_follow": ("user_id",),
    "user_unfollow": ("user_id",),
    "story_like": ("story_id",),
    "story_unlike": ("story_id",),
    "story_poll_vote": ("story_id", "poll_id", "vote"),
    "user_info_by_username": ("username",),
    "user_stories": ("user_id",),
    "story_pk_from_url": ("url",),
    "media_pk_from_url": ("url",),
    "media_id": ("media_pk",),
}


def verify_installed_signatures() -> dict[str, Any]:
    """Check called instagrapi methods against the actually installed version.

    Returns a report with the installed version, per-method parameter lists and
    any missing required parameters. Called once at application startup; run
    ``python check_signatures.py`` for a standalone report.
    """
    import instagrapi
    from importlib.metadata import version, PackageNotFoundError

    try:
        installed_version = version("instagrapi")
    except PackageNotFoundError:
        installed_version = getattr(instagrapi, "__version__", "unknown")

    problems: dict[str, str] = {}
    observed: dict[str, str] = {}
    for name, required in EXPECTED_SIGNATURES.items():
        method = getattr(Client, name, None)
        if method is None:
            problems[name] = "method missing"
            continue
        params = tuple(
            p.name
            for p in inspect.signature(method).parameters.values()
            if p.name != "self"
        )
        observed[name] = f"{name}({', '.join(params)})"
        missing = [p for p in required if p not in params]
        if missing:
            problems[name] = f"missing parameters: {', '.join(missing)}"

    report = {
        "instagrapi_version": installed_version,
        "methods": observed,
        "problems": problems,
    }
    if problems:
        LOGGER.error("instagrapi signature mismatch: %s", problems)
    else:
        LOGGER.info(
            "Verified %d instagrapi methods against instagrapi %s",
            len(EXPECTED_SIGNATURES),
            installed_version,
        )
    return report


# ---------------------------------------------------------------------------
# Structured errors / results
# ---------------------------------------------------------------------------


class IGActionError(Exception):
    """A structured, API-safe Instagram failure."""

    def __init__(
        self,
        code: str,
        message: str,
        status_code: int = 502,
        retry_after: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.retry_after = retry_after

    def as_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"error": self.code, "message": self.message}
        if self.retry_after is not None:
            result["retry_after_seconds"] = self.retry_after
        return result


class ChallengeNeeded(Exception):
    """Login stopped at a checkpoint; the UI must ask the user for a code."""

    def __init__(self, message: str, settings: dict | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.settings = settings or {}


@dataclass
class ActionResult:
    """Result of ``run_action``; safe to return as JSON."""

    ok: bool
    data: Any = None
    error: dict[str, Any] | None = None
    http_status: int = 200

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "data": self.data, "error": self.error}


# ---------------------------------------------------------------------------
# Pending (in-memory only) login challenges
# ---------------------------------------------------------------------------


@dataclass
class PendingChallenge:
    """Short-lived, in-memory login state. Never written to disk or logged."""

    id: str
    username: str
    password: str
    proxy: str | None
    account_id: int | None = None
    owner_id: int | None = None
    delays: tuple[int, int] = (2, 8)
    created_at: datetime = field(default_factory=utcnow)
    settings: dict[str, Any] = field(default_factory=dict)
    code: str | None = None
    attempts: int = 0


_PENDING: dict[str, PendingChallenge] = {}
_PENDING_LOCK = threading.Lock()
_PENDING_TTL_SECONDS = 600


def store_pending(pending: PendingChallenge) -> None:
    """Keep a pending login challenge in memory for the next code submission."""
    with _PENDING_LOCK:
        _PENDING[pending.id] = pending


def get_pending(pending_id: str) -> PendingChallenge | None:
    """Return a non-expired pending challenge, dropping expired entries."""
    now = utcnow()
    with _PENDING_LOCK:
        pending = _PENDING.get(pending_id)
        if pending and (now - pending.created_at).total_seconds() > _PENDING_TTL_SECONDS:
            _PENDING.pop(pending_id, None)
            return None
        return pending


def drop_pending(pending_id: str) -> None:
    """Forget a pending challenge (on success or fatal error)."""
    with _PENDING_LOCK:
        _PENDING.pop(pending_id, None)


# ---------------------------------------------------------------------------
# Client construction / login
# ---------------------------------------------------------------------------


def make_client(
    settings: dict[str, Any] | None = None,
    proxy: str | None = None,
    delays: tuple[int, int] = (2, 8),
) -> Client:
    """Build a Client with the per-account proxy and randomized delay range."""
    return Client(
        settings=settings,
        proxy=proxy or None,
        delay_range=[delays[0], delays[1]],
        logger=LOGGER,
        override_app_version=True,
    )


def account_snapshot(account: IGAccount) -> dict[str, Any]:
    """Copy account fields into a plain dict safe to pass across threads."""
    return {
        "id": account.id,
        "username": account.username,
        "user_id": account.user_id,
        "enc_settings": account.enc_settings,
        "proxy": account.proxy,
        "delay_min": account.delay_min,
        "delay_max": account.delay_max,
        "status": account.status,
        "counter_date": account.counter_date,
        "like_count": account.like_count,
        "comment_count": account.comment_count,
        "follow_count": account.follow_count,
        "daily_like_limit": account.daily_like_limit,
        "daily_comment_limit": account.daily_comment_limit,
        "daily_follow_limit": account.daily_follow_limit,
    }


def load_client(account: dict[str, Any]) -> Client:
    """Decrypt the stored session and build a ready-to-use Client."""
    settings = decrypt_session(account["enc_settings"])
    return make_client(
        settings=settings,
        proxy=account.get("proxy"),
        delays=(account.get("delay_min", 2), account.get("delay_max", 8)),
    )


def login_client(
    username: str,
    password: str,
    proxy: str | None = None,
    verification_code: str = "",
    settings: dict[str, Any] | None = None,
    code_getter: Callable[[], str] | None = None,
    delays: tuple[int, int] = (2, 8),
) -> Client:
    """Log in (optionally with a code) and return an authenticated Client.

    Raises ``ChallengeNeeded`` with the partial settings so the caller can keep
    the same device/proxy for the code submission. The password/code are held
    only in memory and are never written to a log.
    """

    def handler(_username: str, _choice: Any) -> str:
        return (code_getter() if code_getter else "") or verification_code or ""

    client = make_client(settings=settings, proxy=proxy, delays=delays)
    client.challenge_code_handler = handler
    with quiet_instagram():
        try:
            client.login(
                username=username.strip(),
                password=password,
                verification_code=verification_code or "",
            )
        except (ChallengeRequired, TwoFactorRequired) as exc:
            last_json = getattr(client, "last_json", None)
            code = (code_getter() if code_getter else "") or verification_code or ""
            if isinstance(last_json, dict) and code:
                try:
                    client.challenge_resolve(last_json)
                    # Resolving a legacy checkpoint may not establish the
                    # session yet; one final login with the same code does.
                    client.login(
                        username=username.strip(),
                        password=password,
                        verification_code=code,
                    )
                except (ChallengeRequired, TwoFactorRequired):
                    raise ChallengeNeeded(
                        "Verification code was rejected or another checkpoint is required.",
                        client.get_settings(),
                    ) from None
            raise ChallengeNeeded(
                "Instagram requires a verification code (email/SMS) or a manual checkpoint.",
                client.get_settings(),
            ) from exc
    if not getattr(client, "user_id", None):
        raise BadCredentials("Login did not return a user id")
    return client


def map_instagram_error(exc: BaseException) -> IGActionError:
    """Map instagrapi exceptions to stable, API-safe error codes."""
    if isinstance(exc, PleaseWaitFewMinutes):
        return IGActionError(
            "cooldown",
            "Instagram asked us to wait a few minutes before more actions.",
            status_code=429,
            retry_after=300,
        )
    if isinstance(exc, RateLimitError):
        return IGActionError(
            "rate_limited",
            "Instagram rate limit reached.",
            status_code=429,
            retry_after=60,
        )
    if isinstance(exc, LoginRequired):
        return IGActionError(
            "login_required",
            "Session expired or logged out. Please re-login this account.",
            status_code=401,
        )
    if isinstance(exc, (ChallengeRequired, TwoFactorRequired)):
        return IGActionError(
            "challenge_required",
            "Instagram requested verification. Re-login with a verification code.",
            status_code=428,
        )
    if isinstance(exc, BadCredentials):
        return IGActionError("bad_credentials", "Invalid credentials.", status_code=401)
    if isinstance(exc, ReloginAttemptExceeded):
        return IGActionError(
            "relogin_attempt_exceeded",
            "Too many re-login attempts; try again later.",
            status_code=409,
        )
    if isinstance(exc, ClientError):
        # Exception messages from instagrapi do not contain credentials, but
        # keep the response short and generic in case a payload is included.
        return IGActionError("instagram_error", "Instagram rejected the request.", status_code=502)
    return IGActionError("unknown_error", "Unexpected error while calling Instagram.", status_code=502)


# ---------------------------------------------------------------------------
# Action execution
# ---------------------------------------------------------------------------

LIMITED_ACTIONS = {
    "like_post": ("like_count", "daily_like_limit", "likes"),
    "story_like": ("like_count", "daily_like_limit", "likes"),
    "comment": ("comment_count", "daily_comment_limit", "comments"),
    "follow": ("follow_count", "daily_follow_limit", "follows"),
}


def _to_jsonable(value: Any) -> Any:
    """Convert instagrapi/pydantic results into JSON-safe primitives."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(k): _to_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_to_jsonable(v) for v in value]
    if isinstance(value, datetime):
        return value.isoformat()
    if hasattr(value, "model_dump"):
        return _to_jsonable(value.model_dump(mode="json"))
    if hasattr(value, "dict"):
        return _to_jsonable(value.dict())
    return str(value)


def _sleep_for_account(account: dict[str, Any]) -> None:
    """Randomized 2-8s (or configured) delay before every Instagram action."""
    low = max(0, int(account.get("delay_min", 2)))
    high = max(low, int(account.get("delay_max", 8)))
    time.sleep(random.uniform(low, high))


def _normalize_target(client: Client, action: str, target: Any) -> Any:
    """Turn user-facing targets (URLs / @names / short ids) into API ids."""
    if target is None:
        return None
    value = str(target).strip()

    if action in {"like_post", "unlike_post", "comment"}:
        if value.startswith("http://") or value.startswith("https://"):
            value = str(client.media_pk_from_url(value))
        # Instagram's private like/unlike endpoints expect "<pk>_<userid>".
        return value if "_" in value else str(client.media_id(value))

    if action in {"story_like", "story_unlike", "story_poll_vote"}:
        if value.startswith("http://") or value.startswith("https://"):
            value = str(client.story_pk_from_url(value))
        # instagrapi requires the full "<pk>_<userid>" story id.
        return value if "_" in value else str(client.media_id(value))

    if action in {"get_user_info", "follow", "unfollow", "get_user_stories"}:
        if value.startswith("http://") or value.startswith("https://"):
            value = value.rstrip("/").split("/")[-1].lstrip("@")
        value = value.lstrip("@")
        if action == "get_user_info":
            return value  # user_info_by_username resolves the username itself
        if not value.isdigit():
            return str(client.user_info_by_username(value).pk)
        return value

    return value


def _execute_action(client: Client, action: str, target: Any, **params: Any) -> Any:
    """Dispatch one action through verified instagrapi method signatures."""
    if action == "like_post":
        return client.media_like(target)
    if action == "unlike_post":
        return client.media_unlike(target)
    if action == "comment":
        text = params.get("text", "")
        if not isinstance(text, str) or not 1 <= len(text) <= 2200:
            raise ValueError("text must be between 1 and 2200 characters")
        return client.media_comment(target, text)
    if action == "follow":
        return client.user_follow(target)
    if action == "unfollow":
        return client.user_unfollow(target)
    if action == "story_like":
        return client.story_like(target)
    if action == "story_unlike":
        return client.story_unlike(target)
    if action == "story_poll_vote":
        poll_id = str(params.get("poll_id", "")).strip()
        vote = params.get("vote")
        if not poll_id:
            raise ValueError("poll_id is required")
        if not isinstance(vote, int) or isinstance(vote, bool) or vote < 0:
            raise ValueError("vote must be a non-negative integer index")
        return client.story_poll_vote(target, poll_id, vote)
    if action == "get_user_info":
        user = client.user_info_by_username(target)
        return _to_jsonable(user)
    if action == "get_user_stories":
        stories = client.user_stories(target)
        return [
            {
                "id": s.id,
                "pk": s.pk,
                "code": s.code,
                "taken_at": s.taken_at.isoformat() if s.taken_at else None,
                "polls": [
                    {
                        "id": p.id,
                        "question": p.question,
                        "options": p.options,
                        "viewer_can_vote": p.viewer_can_vote,
                    }
                    for p in (s.polls or [])
                ],
            }
            for s in stories
        ]
    raise KeyError(f"Unsupported action: {action}")


def _reset_daily_if_needed(account: dict[str, Any], db: Any) -> None:
    """Reset per-account counters at UTC midnight."""
    today = utcnow().date().isoformat()
    if account.get("counter_date") == today:
        return
    obj = db.get(IGAccount, account["id"])
    if obj:
        obj.counter_date = today
        obj.like_count = 0
        obj.comment_count = 0
        obj.follow_count = 0
        db.commit()
    account.update({"counter_date": today, "like_count": 0, "comment_count": 0, "follow_count": 0})


def _check_daily_limit(account: dict[str, Any], action: str, db: Any) -> None:
    """Block an action when its configured daily counter is exhausted."""
    _reset_daily_if_needed(account, db)
    limit_rule = LIMITED_ACTIONS.get(action)
    if not limit_rule:
        return
    counter_key, limit_key, label = limit_rule
    if int(account.get(counter_key, 0)) >= int(account.get(limit_key, 0)):
        raise IGActionError(
            "daily_limit_exceeded",
            f"Daily {label} limit reached for this account; increase the limit or try tomorrow.",
            status_code=429,
        )


def _record_success(account: dict[str, Any], action: str, db: Any) -> None:
    """Update last_used, status and the relevant daily counter."""
    obj = db.get(IGAccount, account["id"])
    if not obj:
        return
    obj.last_used = utcnow()
    if obj.status != "banned":
        obj.status = "active"
    rule = LIMITED_ACTIONS.get(action)
    if rule:
        setattr(obj, rule[0], int(getattr(obj, rule[0]) or 0) + 1)
    db.commit()


def _mark_status(account: dict[str, Any], status: str, db: Any) -> None:
    """Set account status (expired/banned) after a login/session failure."""
    obj = db.get(IGAccount, account["id"])
    if obj:
        obj.status = status
        db.commit()


def run_action(account: dict[str, Any], action_name: str, **kwargs: Any) -> ActionResult:
    """Load the encrypted session, apply proxy + delay and run one action.

    Handles ChallengeRequired, LoginRequired, RateLimitError and cooldowns,
    retries a rate-limited action at most once, and writes an ActionLog row.
    ``kwargs`` may contain ``target``, ``text``, ``poll_id``, ``vote`` and an
    optional SQLAlchemy ``db`` session.
    """
    db = kwargs.pop("db", None)
    own_db = db is None
    if own_db:
        db = SessionLocal()
    target = kwargs.pop("target", None)
    error_code: str | None = None
    result: ActionResult | None = None
    try:
        if action_name not in {
            "like_post", "unlike_post", "comment", "follow", "unfollow",
            "story_like", "story_unlike", "story_poll_vote",
            "get_user_info", "get_user_stories",
        }:
            raise KeyError(f"Unsupported action: {action_name}")
        if action_name == "comment":
            text = kwargs.get("text")
            if not isinstance(text, str) or not 1 <= len(text) <= 2200:
                raise ValueError("text must be between 1 and 2200 characters")
        if action_name == "story_poll_vote":
            if not str(kwargs.get("poll_id") or "").strip():
                raise ValueError("poll_id is required")
            vote = kwargs.get("vote")
            if not isinstance(vote, int) or isinstance(vote, bool) or vote < 0:
                raise ValueError("vote must be a non-negative integer index")

        _check_daily_limit(account, action_name, db)
        client = load_client(account)
        normalized = _normalize_target(client, action_name, target)
        _sleep_for_account(account)

        retry_delay = max(0, int(kwargs.pop("rate_limit_retry_delay", 10)))
        for attempt in range(2):
            try:
                data = _execute_action(client, action_name, normalized, **kwargs)
                break
            except RateLimitError:
                if attempt == 0:
                    time.sleep(retry_delay)  # at most one automatic retry
                    continue
                raise
        _record_success(account, action_name, db)
        db.add(
            ActionLog(
                account_id=account["id"],
                action=action_name,
                target_id=str(normalized)[:255] if normalized is not None else None,
                status="ok",
            )
        )
        db.commit()
        result = ActionResult(ok=True, data=_to_jsonable(data))
        return result
    except IGActionError as exc:
        error_code = exc.code
        result = ActionResult(ok=False, error=exc.as_dict(), http_status=exc.status_code)
    except (ChallengeRequired, LoginRequired, RateLimitError, PleaseWaitFewMinutes, ClientError) as exc:
        mapped = map_instagram_error(exc)
        error_code = mapped.code
        if mapped.code == "login_required":
            _mark_status(account, "expired", db)
        elif "suspended" in str(exc).lower() or "disabled" in str(exc).lower():
            _mark_status(account, "banned", db)
        result = ActionResult(ok=False, error=mapped.as_dict(), http_status=mapped.status_code)
    except (ValueError, KeyError) as exc:
        error_code = "invalid_request"
        result = ActionResult(
            ok=False,
            error={"error": error_code, "message": str(exc)},
            http_status=400,
        )
    except Exception as exc:  # noqa: BLE001 - never leak a raw exception payload
        LOGGER.exception("Unexpected error in run_action (%s)", action_name)
        error_code = "unknown_error"
        result = ActionResult(
            ok=False,
            error={"error": error_code, "message": "Unexpected error while calling Instagram."},
            http_status=502,
        )
    finally:
        if result is None or not result.ok:
            db.add(
                ActionLog(
                    account_id=account["id"],
                    action=action_name,
                    target_id=str(target)[:255] if target is not None else None,
                    status="error",
                    error_code=error_code,
                )
            )
            db.commit()
        if own_db:
            db.close()
    assert result is not None
    return result
