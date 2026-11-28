"""Fernet helpers for encrypting instagrapi session settings at rest.

The Fernet key is never stored in the database. Provide ``FERNET_KEY`` in the
environment (``python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"``).
If it is missing, a key is generated once in ``DATA_DIR/fernet.key`` with 0600
permissions. Losing that key makes all stored sessions unreadable.
"""

from __future__ import annotations

import json
import os
import stat
from functools import lru_cache
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

DATA_DIR = Path(os.getenv("DATA_DIR", str(Path(__file__).resolve().parent / "data")))


def _load_key(env_name: str, path: Path) -> bytes:
    """Read a key from the environment, creating a local key file if needed."""
    env_value = os.getenv(env_name, "").strip()
    if env_value:
        key = env_value.encode()
        Fernet(key)  # validates base64 / length
        return key

    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
    except OSError:
        pass
    if path.exists():
        key = path.read_bytes().strip()
        Fernet(key)
        return key

    key = Fernet.generate_key()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    return key


@lru_cache(maxsize=1)
def get_fernet() -> Fernet:
    """Return the process-wide Fernet instance (key loaded exactly once)."""
    return Fernet(_load_key("FERNET_KEY", DATA_DIR / "fernet.key"))


def encrypt_session(settings: dict[str, Any]) -> str:
    """Serialize an instagrapi ``get_settings()`` dict and encrypt it."""
    payload = json.dumps(settings, separators=(",", ":"), default=str).encode("utf-8")
    return get_fernet().encrypt(payload).decode("ascii")


def decrypt_session(token: str) -> dict[str, Any]:
    """Decrypt a stored session token back into an instagrapi settings dict."""
    try:
        payload = get_fernet().decrypt(token.encode("ascii"))
    except InvalidToken as exc:
        raise RuntimeError(
            "Could not decrypt stored session (wrong FERNET_KEY or corrupted data)."
        ) from exc
    return json.loads(payload.decode("utf-8"))
