#!/usr/bin/env python3
"""Standalone Authentik client_credentials JWT minter for NATS (client_id=nats-bus)."""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import os
import ssl
import stat
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

DEFAULT_TOKEN_URL = ""
DEFAULT_CREDENTIALS_FILE = "~/.config/antigravity-homelab/credentials.json"
DEFAULT_CLIENT_ID = "nats-bus"
DEFAULT_SCOPE = "openid profile groups"
DEFAULT_TIMEOUT_S = 15.0
USER_AGENT = "antigravity-nats-auth/0.1"
ALLOWED_AUTH_HOSTS: frozenset[str] = frozenset()


def allowed_auth_hosts(env: Mapping[str, str] | None = None) -> frozenset[str]:
    """Parse allowed HTTPS token hosts from NATS_ALLOWED_AUTH_HOSTS or ALLOWED_AUTH_HOSTS."""
    e = env if env is not None else os.environ
    raw = (
        e.get("NATS_ALLOWED_AUTH_HOSTS") or e.get("ALLOWED_AUTH_HOSTS") or ""
    ).strip()
    if not raw:
        return ALLOWED_AUTH_HOSTS
    return frozenset(h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip())


class NatsAuthError(Exception):
    """Safe-to-log NATS authentication error (never includes secrets)."""


@dataclass(frozen=True)
class NatsCredentials:
    username: str
    app_password: str
    token_url: str = DEFAULT_TOKEN_URL


def default_tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def require_token_url(
    url: str,
    *,
    allowed_hosts: frozenset[str] | None = None,
    allow_loopback_http: bool = False,
    env: Mapping[str, str] | None = None,
) -> urllib.parse.SplitResult:
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError(
            "token url is required (set AUTHENTIK_TOKEN_URL or token_url in credentials)"
        )
    hosts = allowed_hosts if allowed_hosts is not None else allowed_auth_hosts(env)
    parts = urllib.parse.urlsplit(cleaned)
    if parts.scheme == "https" and parts.hostname:
        host = parts.hostname.lower().rstrip(".")
        if host in hosts:
            return parts
        raise ValueError(f"token url host '{host}' is not allowed")
    if allow_loopback_http and parts.scheme == "http" and parts.hostname:
        try:
            if ipaddress.ip_address(parts.hostname).is_loopback:
                return parts
        except ValueError:
            pass
    raise ValueError("token url must use https to an allowed auth host")


def jwt_exp(token: str) -> float | None:
    try:
        segs = token.split(".")
        if len(segs) < 2:
            return None
        payload = segs[1] + "=" * (-len(segs[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
        exp = claims.get("exp")
        if isinstance(exp, (int, float)):
            return float(exp)
    except Exception:
        pass
    return None


def _read_owner_only_text(path: Path, missing_err: str) -> str:
    """Open file descriptor, verify 0600 mode via fstat (no TOCTOU), and read."""
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except FileNotFoundError:
        raise NatsAuthError(missing_err) from None
    except OSError:
        raise NatsAuthError("credentials_file_unreadable") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise NatsAuthError("credentials_file_not_regular")
        if os.name == "posix":
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o077:
                raise NatsAuthError(
                    f"credentials_file_insecure_permissions: mode {oct(mode)} (must be 0600)"
                )
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            return fh.read()
    finally:
        if fd >= 0:
            os.close(fd)


def load_credentials(
    credentials_file: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
    allowed_hosts: frozenset[str] | None = None,
    allow_loopback_http: bool = False,
) -> NatsCredentials:
    e = env if env is not None else os.environ
    env_user = (e.get("AUTHENTIK_USERNAME") or "").strip()
    env_pw_file = (e.get("AUTHENTIK_APP_PASSWORD_FILE") or "").strip()
    env_token_url = (e.get("AUTHENTIK_TOKEN_URL") or "").strip()

    if env_user and env_pw_file:
        p = Path(os.path.expanduser(env_pw_file))
        pw = _read_owner_only_text(p, "app_password_file_not_found").strip()
        if not pw:
            raise NatsAuthError("app_password_empty")
        t_url = env_token_url or DEFAULT_TOKEN_URL
        require_token_url(
            t_url,
            allowed_hosts=allowed_hosts,
            allow_loopback_http=allow_loopback_http,
            env=e,
        )
        return NatsCredentials(username=env_user, app_password=pw, token_url=t_url)

    raw_path = (
        credentials_file
        or e.get("HOMELAB_AUTH_CONFIG")
        or e.get("ANTIGRAVITY_HOMELAB_CREDENTIALS")
        or DEFAULT_CREDENTIALS_FILE
    )
    p = Path(os.path.expanduser(raw_path))
    raw_text = _read_owner_only_text(p, "credentials_file_not_found")
    try:
        data = json.loads(raw_text)
    except Exception:
        raise NatsAuthError("credentials_file_invalid_json") from None
    if not isinstance(data, dict):
        raise NatsAuthError("credentials_file_invalid_shape")
    user = str(data.get("username") or "").strip()
    pw = str(data.get("app_password") or "").strip()
    t_url = (
        env_token_url or str(data.get("token_url") or "").strip() or DEFAULT_TOKEN_URL
    )
    if not user or not pw:
        raise NatsAuthError("credentials_missing_username_or_password")
    require_token_url(
        t_url,
        allowed_hosts=allowed_hosts,
        allow_loopback_http=allow_loopback_http,
        env=e,
    )
    return NatsCredentials(username=user, app_password=pw, token_url=t_url)


def mint_nats_jwt(
    creds: NatsCredentials,
    *,
    client_id: str = DEFAULT_CLIENT_ID,
    scope: str = DEFAULT_SCOPE,
    timeout: float = DEFAULT_TIMEOUT_S,
    ssl_context: ssl.SSLContext | None = None,
    allowed_hosts: frozenset[str] | None = None,
    allow_loopback_http: bool = False,
    env: Mapping[str, str] | None = None,
) -> str:
    parsed = require_token_url(
        creds.token_url,
        allowed_hosts=allowed_hosts,
        allow_loopback_http=allow_loopback_http,
        env=env,
    )
    body = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": client_id.strip(),
            "username": creds.username,
            "password": creds.app_password,
            "scope": scope.strip(),
        }
    ).encode("utf-8")

    path = parsed.path or "/application/o/token/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    if parsed.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            parsed.hostname,
            parsed.port or 443,
            timeout=timeout,
            context=ssl_context or default_tls_context(),
        )
    else:
        conn = http.client.HTTPConnection(
            parsed.hostname, parsed.port or 80, timeout=timeout
        )

    try:
        conn.request(
            "POST",
            path,
            body=body,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Content-Length": str(len(body)),
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            },
        )
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
    except Exception as exc:
        raise NatsAuthError(f"nats_token_request_failed:{type(exc).__name__}") from None
    finally:
        conn.close()

    if 300 <= status < 400:
        raise NatsAuthError(f"nats_token_redirect_refused_{status}")
    if status != 200:
        raise NatsAuthError(f"nats_token_http_{status}")
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise NatsAuthError("nats_token_invalid_json") from None

    tok = data.get("access_token") if isinstance(data, dict) else None
    if not isinstance(tok, str) or not tok.strip():
        raise NatsAuthError("nats_missing_access_token")
    if any(c in tok for c in ("\r", "\n", " ", "\t")):
        raise NatsAuthError("nats_invalid_token_characters")

    exp = jwt_exp(tok)
    if exp is not None and exp <= time.time():
        raise NatsAuthError("nats_minted_token_already_expired")
    return tok
