#!/usr/bin/env python3
"""Unit tests for authentik_nats_auth.py (including guard-break assertions)."""

from __future__ import annotations

import base64
import json
import os
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "plugin" / "nats" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import authentik_nats_auth as ana  # noqa: E402


def make_jwt(exp: float, sub: str = "test-agent") -> str:
    head = (
        base64.urlsafe_b64encode(json.dumps({"alg": "RS256"}).encode())
        .rstrip(b"=")
        .decode()
    )
    body = (
        base64.urlsafe_b64encode(json.dumps({"sub": sub, "exp": int(exp)}).encode())
        .rstrip(b"=")
        .decode()
    )
    return f"{head}.{body}.sig"


class MockAuthServer:
    def __init__(self):
        self.expected_user = "test-agent"
        self.expected_pass = "synthetic-nats-secret-value-001"
        self.redirect_next = False
        self.expired_next = False
        self.bad_json_next = False
        self.seen: list[dict[str, list[str]]] = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.url = (
            f"http://127.0.0.1:{self.server.server_address[1]}/application/o/token/"
        )
        self._t = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._t.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def _handler(self):
        parent = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002, ARG002
                return

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n).decode("utf-8") if n else ""
                form = urllib.parse.parse_qs(raw, keep_blank_values=True)
                parent.seen.append(form)

                if parent.redirect_next:
                    parent.redirect_next = False
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example/steal")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                if parent.bad_json_next:
                    parent.bad_json_next = False
                    body = b"not-json"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                ok = (
                    form.get("grant_type") == ["client_credentials"]
                    and form.get("client_id") == ["nats-bus"]
                    and form.get("username") == [parent.expected_user]
                    and form.get("password") == [parent.expected_pass]
                )
                if not ok:
                    body = b'{"error":"invalid_client"}'
                    self.send_response(401)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                exp = time.time() - 10 if parent.expired_next else time.time() + 600
                parent.expired_next = False
                tok = make_jwt(exp, sub=parent.expected_user)
                body = json.dumps({"access_token": tok, "expires_in": 600}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return H


class AuthentikNatsAuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.srv = MockAuthServer()

    def tearDown(self):
        self.srv.close()
        self.tmp.cleanup()

    def test_token_url_rejects_loopback_http_by_default_and_unknown_hosts(self):
        # Empty allowlist fails closed for any remote HTTPS host.
        with self.assertRaises(ValueError):
            ana.require_token_url("https://auth.example.com/application/o/token/")
        ana.require_token_url(
            "https://auth.example.com/application/o/token/",
            allowed_hosts=frozenset({"auth.example.com"}),
        )
        ana.require_token_url(
            "https://auth.example.com/application/o/token/",
            env={"NATS_ALLOWED_AUTH_HOSTS": "auth.example.com"},
        )
        with self.assertRaises(ValueError):
            ana.require_token_url("http://127.0.0.1:8080/application/o/token/")
        ana.require_token_url(
            "http://127.0.0.1:8080/application/o/token/", allow_loopback_http=True
        )
        with self.assertRaises(ValueError):
            ana.require_token_url(
                "https://evil.example/application/o/token/",
                allowed_hosts=frozenset({"auth.example.com"}),
            )

    def test_default_tls_context_enforces_hostname_and_cert_required(self):
        ctx = ana.default_tls_context()
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_load_credentials_refuses_non_0600_mode(self):
        p = Path(self.tmp.name) / "credentials.json"
        p.write_text(
            json.dumps(
                {
                    "username": "test-agent",
                    "app_password": "synthetic-nats-secret-value-001",
                    "token_url": "https://auth.example.com/application/o/token/",
                }
            ),
            encoding="utf-8",
        )
        os.chmod(p, 0o644)
        with self.assertRaises(ana.NatsAuthError):
            ana.load_credentials(
                credentials_file=str(p),
                allowed_hosts=frozenset({"auth.example.com"}),
            )

        os.chmod(p, 0o600)
        creds = ana.load_credentials(
            credentials_file=str(p),
            allowed_hosts=frozenset({"auth.example.com"}),
        )
        self.assertEqual(creds.username, "test-agent")

    def test_mint_success_and_rejects_expired_token(self):
        creds = ana.NatsCredentials(
            username="test-agent",
            app_password="synthetic-nats-secret-value-001",
            token_url=self.srv.url,
        )
        tok = ana.mint_nats_jwt(creds, allow_loopback_http=True)
        self.assertEqual(len(tok.split(".")), 3)

        self.srv.expired_next = True
        with self.assertRaises(ana.NatsAuthError) as ctx:
            ana.mint_nats_jwt(creds, allow_loopback_http=True)
        self.assertIn("expired", str(ctx.exception))

    def test_error_paths_never_leak_secret(self):
        secret = "synthetic-nats-secret-value-001"
        creds = ana.NatsCredentials(
            username="test-agent", app_password=secret, token_url=self.srv.url
        )

        self.srv.redirect_next = True
        with self.assertRaises(ana.NatsAuthError) as c1:
            ana.mint_nats_jwt(creds, allow_loopback_http=True)
        self.assertIn("redirect", str(c1.exception))
        self.assertNotIn(secret, str(c1.exception))

        self.srv.bad_json_next = True
        with self.assertRaises(ana.NatsAuthError) as c2:
            ana.mint_nats_jwt(creds, allow_loopback_http=True)
        self.assertNotIn(secret, str(c2.exception))

        bad_creds = ana.NatsCredentials(
            username="test-agent", app_password=secret, token_url="http://127.0.0.1:1/x"
        )
        with self.assertRaises(ana.NatsAuthError) as c3:
            ana.mint_nats_jwt(bad_creds, timeout=0.5, allow_loopback_http=True)
        self.assertNotIn(secret, str(c3.exception))


if __name__ == "__main__":
    unittest.main()
