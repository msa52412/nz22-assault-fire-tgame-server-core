"""Bounded TLS account API used by our own launcher; no credential persistence.

One request/response per verified TLS connection. Passwords and invitation
credentials are never written, printed, placed in argv or included in errors.
The service is independent of TCLS authentication and uses the existing framed
JSON transport format (network-order uint32 length, at most 4096 UTF-8 bytes).
"""
from __future__ import annotations
from dataclasses import dataclass, field
import ipaddress
import math
from pathlib import Path
import re
import socket
import ssl
import time
from .remote import receive_header, send_header
from .verified_tls import create_verified_context

SAFE_ERRORS = frozenset({
    "invalid_password", "authentication_failed", "activation_code_expired",
    "activation_expired", "server_busy", "invalid_request", "login_rejected",
    "invalid_username", "username_taken", "invalid_activation_code",
    "activation_code_invalid", "account_disabled", "invalid_credentials",
    "registration_failed", "request_rejected", "registration_rejected",
    "service_unavailable", "activation_code_used", "rate_limited",
    "activation_used", "activation_invalid",
})


class AccountError(ValueError):
    """Stable safe code only; untrusted server messages are never echoed."""


@dataclass(frozen=True)
class AccountSession:
    uin: int
    credential: dict = field(repr=False)
    expires_at: float | None = None
    username: str = ""

    def __post_init__(self):
        if type(self.uin) is not int or not 0 < self.uin < 4294967296:
            raise AccountError("invalid_server_response")
        credential = self.credential
        if (
            type(credential) is not dict
            or credential.get("uin") != self.uin
            or type(credential.get("uin")) is not int
            or type(credential.get("invite_id")) is not str
            or re.fullmatch("[0-9a-f]{32}", credential["invite_id"]) is None
            or type(credential.get("secret")) is not str
            or re.fullmatch("[0-9a-f]{64}", credential["secret"]) is None
        ):
            raise AccountError("invalid_server_response")
        if self.expires_at is not None:
            if type(self.expires_at) not in (int, float) or not math.isfinite(self.expires_at) or self.expires_at <= 0:
                raise AccountError("invalid_server_response")
        object.__setattr__(self, "credential", {name: credential[name] for name in ("invite_id", "secret", "uin")})

    def require_live(self, now=None):
        if self.expires_at is not None and (time.time() if now is None else now) >= self.expires_at:
            raise AccountError("session_expired")

    def as_runtime_session(self):
        """Secret-bearing trusted runtime payload; never print or serialize."""
        self.require_live()
        return dict(uin=self.uin, credential=dict(self.credential), expires_at=self.expires_at, username=self.username)


def validate_username(username):
    if type(username) is not str or re.fullmatch("[A-Za-z0-9_.-]{3,32}", username) is None:
        raise AccountError("invalid_username")
    return username


def validate_password(password):
    if type(password) is not str:
        raise AccountError("invalid_password")
    try:
        raw = password.encode("utf8")
    except UnicodeError:
        raise AccountError("invalid_password") from None
    if not 8 <= len(raw) <= 128 or b"\x00" in raw:
        raise AccountError("invalid_password")
    return password


def validate_activation(code):
    if type(code) is not str or not 8 <= len(code) <= 128 or re.fullmatch("[A-Za-z0-9_-]+", code) is None:
        raise AccountError("invalid_activation_code")
    return code


def _hostname(value):
    if type(value) is not str or not value or len(value) > 253:
        raise AccountError("invalid_account_endpoint")
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        if re.fullmatch("[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", value) is None:
            raise AccountError("invalid_account_endpoint") from None
        return value


class AccountClient:
    def __init__(self, host, port, server_name, ca, *, timeout=15, sni_enabled=True):
        self.host = _hostname(host)
        self.server_name = _hostname(server_name)
        if type(port) is not int or not 1 <= port <= 65535:
            raise AccountError("invalid_account_endpoint")
        if type(timeout) not in (int, float) or not 0 < timeout <= 60:
            raise AccountError("invalid_account_timeout")
        self.port, self.timeout = port, timeout
        self.ca = Path(ca)
        try:
            self.tls = create_verified_context(self.ca, sni_enabled=sni_enabled)
        except (OSError, ssl.SSLError, ValueError):
            raise AccountError("TLS_CA_missing_or_invalid") from None

    def _request(self, action, username, password, activation_code=None):
        validate_username(username)
        validate_password(password)
        request = dict(action=action, username=username, password=password)
        if action == "register":
            request["activation_code"] = validate_activation(activation_code)
        connection = raw = None
        try:
            raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
            connection = self.tls.wrap_socket(raw, server_hostname=self.server_name)
            connection.settimeout(self.timeout)
            send_header(connection, dict(version=1, service="account_api"))
            acknowledgment = receive_header(connection)
            if acknowledgment.get("ok") is not True:
                raise AccountError("service_unavailable")
            send_header(connection, request)
            response = receive_header(connection)
        except AccountError:
            raise
        except ssl.SSLCertVerificationError:
            raise AccountError("TLS_server_verification_failed") from None
        except (socket.timeout, TimeoutError):
            raise AccountError("account_connection_timeout") from None
        except (OSError, ssl.SSLError):
            raise AccountError("account_connection_failed") from None
        except (ValueError, EOFError, UnicodeError):
            raise AccountError("invalid_server_response") from None
        finally:
            if connection is not None:
                connection.close()
            elif raw is not None:
                raw.close()
            request.clear()

        if response.get("ok") is not True:
            error = response.get("error")
            if type(error) is str and error in SAFE_ERRORS:
                raise AccountError(error)
            raise AccountError("registration_failed" if action == "register" else "authentication_failed")

        try:
            account = response["account"]
            if (
                type(account) is not dict
                or type(account.get("uin")) is not int
                or not 0 < account["uin"] < 4294967296
                or type(account.get("username")) is not str
            ):
                raise AccountError("invalid_server_response")
            validate_username(account["username"])
            if account["username"].casefold() != username.casefold():
                raise AccountError("invalid_server_response")
            if action == "register":
                return {"uin": account["uin"], "username": account["username"]}
            expires_in = response.get("expires_in", 3600)
            if type(expires_in) not in (int, float) or not math.isfinite(expires_in) or not 0 < expires_in <= 86400:
                raise AccountError("invalid_server_response")
            expires_at = response.get("expires_at", time.time() + expires_in)
            session = AccountSession(account["uin"], response["credential"], expires_at, account["username"])
            session.require_live()
            return session
        except (KeyError, TypeError, ValueError):
            raise AccountError("invalid_server_response") from None

    def register(self, username, password, activation_code):
        return self._request("register", username, password, activation_code)

    def check_connection(self):
        connection = raw = None
        try:
            raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
            connection = self.tls.wrap_socket(raw, server_hostname=self.server_name)
            connection.settimeout(self.timeout)
            send_header(connection, dict(version=1, service="account_api"))
            acknowledgment = receive_header(connection)
            if acknowledgment.get("ok") is not True:
                raise AccountError("service_unavailable")
            return {"ok": True}
        except AccountError:
            raise
        except ssl.SSLCertVerificationError:
            raise AccountError("TLS_server_verification_failed") from None
        except (socket.timeout, TimeoutError):
            raise AccountError("account_connection_timeout") from None
        except (OSError, ssl.SSLError):
            raise AccountError("account_connection_failed") from None
        except (ValueError, EOFError, UnicodeError):
            raise AccountError("invalid_server_response") from None
        finally:
            if connection is not None:
                connection.close()
            elif raw is not None:
                raw.close()

    def login(self, username, password):
        return self._request("login", username, password)
