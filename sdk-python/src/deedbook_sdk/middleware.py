"""Middlewares d'intégration applicative ASGI et WSGI avec contrat zéro plantage."""

from __future__ import annotations

import inspect
import logging
import uuid
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from deedbook_sdk.client import AsyncAuditClient, AuditClient

logger = logging.getLogger("deedbook_sdk.middleware")

_METHOD_TO_ACTION = {
    "GET": "read",
    "HEAD": "read",
    "OPTIONS": "read",
    "POST": "create",
    "PUT": "update",
    "PATCH": "update",
    "DELETE": "delete",
}


def _build_http_event(
    *,
    method: str,
    path: str,
    status_code: int,
    corr_id: str,
    client_ip: str,
    app_name: str,
) -> dict[str, Any]:
    """Construit un événement HTTP conforme au schéma d'ingestion serveur v1.0"""
    if status_code < 400:
        result_status = "success"
    elif status_code in (401, 403):
        result_status = "denied"
    else:
        result_status = "error"

    safe_app = (app_name or "app")[:64]

    return {
        "action": _METHOD_TO_ACTION.get(method.upper(), "read"),
        "actor": {"type": "system"},
        "service_account": safe_app,
        "correlation_id": corr_id,
        "resource": {"type": "other", "name": path or "/"},
        "result": {
            "status": result_status,
            "code": str(status_code),
        },
        "origin": {
            "ip": client_ip,
            "app": safe_app,
        },
    }


class DeedbookASGIMiddleware:
    """Middleware ASGI (FastAPI, Starlette) pour la capture automatique d'audit.

    Contrat garanti : zéro plantage hôte. Même si l'audit échoue, la requête hôte
    n'est jamais interrompue ni ralentie.
    """

    def __init__(
        self,
        app: Any,
        client: AuditClient | AsyncAuditClient,
        *,
        exclude_paths: list[str] | None = None,
    ) -> None:
        self.app = app
        self.client = client
        self.exclude_paths = frozenset(exclude_paths or ["/health", "/metrics", "/favicon.ico"])

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[..., Any],
        send: Callable[..., Any],
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path in self.exclude_paths:
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET").upper()
        headers = dict(scope.get("headers", []))

        corr_id: str | None = None
        for key in (b"x-correlation-id", b"x-request-id"):
            if key in headers:
                corr_id = headers[key].decode("latin1", errors="ignore").strip()
                break

        if not corr_id:
            corr_id = f"corr-{uuid.uuid4().hex[:12]}"

        client_host = None
        client_info = scope.get("client")
        if client_info and isinstance(client_info, tuple) and len(client_info) > 0:
            client_host = str(client_info[0])

        status_code = 500

        async def send_wrapper(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = message.get("status", 200)
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            try:
                event = _build_http_event(
                    method=method,
                    path=path,
                    status_code=status_code,
                    corr_id=corr_id,
                    client_ip=client_host or "unknown",
                    app_name=self.client.app_name,
                )
                maybe_coro = self.client.emit(event)
                if inspect.isawaitable(maybe_coro):
                    await maybe_coro
            except Exception as exc:
                logger.error("DeedbookASGIMiddleware: exception interceptée : %s", exc)


class DeedbookWSGIMiddleware:
    """Middleware WSGI (Django, Flask) pour la capture automatique d'audit.

    Contrat garanti : zéro plantage hôte.
    """

    def __init__(
        self,
        app: Any,
        client: AuditClient | AsyncAuditClient,
        *,
        exclude_paths: list[str] | None = None,
    ) -> None:
        self.app = app
        self.client = client
        self.exclude_paths = frozenset(exclude_paths or ["/health", "/metrics", "/favicon.ico"])

    def __call__(
        self,
        environ: dict[str, Any],
        start_response: Callable[..., Any],
    ) -> Any:
        path = environ.get("PATH_INFO", "")
        if path in self.exclude_paths:
            return self.app(environ, start_response)

        method = environ.get("REQUEST_METHOD", "GET").upper()
        corr_id = environ.get("HTTP_X_CORRELATION_ID") or environ.get("HTTP_X_REQUEST_ID")
        if not corr_id:
            corr_id = f"corr-{uuid.uuid4().hex[:12]}"

        client_ip = environ.get("REMOTE_ADDR") or "unknown"
        status_code = 500

        def start_response_wrapper(
            status_line: str,
            response_headers: list[tuple[str, str]],
            exc_info: Any = None,
        ) -> Any:
            nonlocal status_code
            try:
                code_str = status_line.split()[0]
                status_code = int(code_str)
            except (IndexError, ValueError):
                status_code = 200
            return start_response(status_line, response_headers, exc_info)

        try:
            return self.app(environ, start_response_wrapper)
        finally:
            try:
                event = _build_http_event(
                    method=method,
                    path=path,
                    status_code=status_code,
                    corr_id=corr_id,
                    client_ip=client_ip,
                    app_name=self.client.app_name,
                )
                self.client.emit(event)
            except Exception as exc:
                logger.error("DeedbookWSGIMiddleware: exception interceptée : %s", exc)
