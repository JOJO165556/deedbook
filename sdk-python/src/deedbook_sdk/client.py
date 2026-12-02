"""Clients d'ingestion deedbook côté application (synchrone et asynchrone)."""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import threading
import uuid
from collections.abc import Callable
from typing import Any

import httpx

logger = logging.getLogger("deedbook_sdk")

_GLOBAL_DISABLED = False
_RETRYABLE_4XX = frozenset({408, 429})


def disable() -> None:
    """Désactive le SDK globalement (ex. feature flag / kill-switch)."""
    global _GLOBAL_DISABLED
    _GLOBAL_DISABLED = True


def enable() -> None:
    """Réactive le SDK globalement."""
    global _GLOBAL_DISABLED
    _GLOBAL_DISABLED = False


class _BaseAuditClient:
    """Socle commun de buffering, normalisation et gestion des abandons."""

    def __init__(
        self,
        engine_url: str,
        api_token: str,
        *,
        app_name: str = "app",
        batch_max_events: int = 100,
        max_buffer_events: int = 10_000,
        on_drop: Callable[[list[dict[str, Any]], str], None] | None = None,
    ) -> None:
        self.engine_url = engine_url.rstrip("/")
        self.api_token = api_token
        self.app_name = app_name
        self.batch_max_events = max(1, batch_max_events)
        self.max_buffer_events = max(1, max_buffer_events)
        self._on_drop = on_drop
        self._disabled = False
        self._lock = threading.Lock()
        self._buffer: list[dict[str, Any]] = []
        self._dropped_events = 0

    @property
    def is_disabled(self) -> bool:
        """Indique si le client ou le module global est désactivé."""
        return self._disabled or _GLOBAL_DISABLED

    @property
    def pending_count(self) -> int:
        """Nombre d'événements actuellement en attente dans la file locale."""
        with self._lock:
            return len(self._buffer)

    @property
    def dropped_events(self) -> int:
        """Nombre cumulé d'événements abandonnés (rejet 4xx permanent ou saturation)."""
        with self._lock:
            return self._dropped_events

    def disable(self) -> None:
        """Désactive cette instance de client."""
        self._disabled = True

    def enable(self) -> None:
        """Réactive cette instance de client."""
        self._disabled = False

    def _notify_drop(self, dropped: list[dict[str, Any]], reason: str) -> None:
        if not dropped:
            return
        with self._lock:
            self._dropped_events += len(dropped)
        logger.error(
            "deedbook_sdk: %d événements abandonnés (%s)",
            len(dropped),
            reason,
        )
        if self._on_drop is not None:
            try:
                self._on_drop(list(dropped), reason)
            except Exception as exc:
                logger.warning("deedbook_sdk: erreur dans on_drop ignorée : %s", exc)

    def _prepare_event(self, event: dict[str, Any]) -> dict[str, Any]:
        ev = dict(event)
        if "schema_version" not in ev:
            ev["schema_version"] = "1.0"
        if "event_id" not in ev:
            ev["event_id"] = str(uuid.uuid4())
        if "idempotency_key" not in ev:
            ev["idempotency_key"] = f"idemp_{uuid.uuid4().hex[:16]}"
        if "occurred_at" not in ev:
            ev["occurred_at"] = dt.datetime.now(dt.UTC).isoformat()

        origin = dict(ev.get("origin") or {})
        if "app" not in origin:
            origin["app"] = self.app_name
        ev["origin"] = origin
        return ev

    def _enqueue(self, event: dict[str, Any] | Any) -> bool:
        """Normalise et empile un événement. Retourne True si flush automatique requis."""
        if self.is_disabled:
            return False

        if not isinstance(event, dict):
            logger.warning("deedbook_sdk: événement ignoré (doit être un dictionnaire)")
            return False

        ev = self._prepare_event(event)
        overflow: list[dict[str, Any]] = []
        should_flush = False
        with self._lock:
            self._buffer.append(ev)
            if len(self._buffer) > self.max_buffer_events:
                excess = len(self._buffer) - self.max_buffer_events
                overflow = self._buffer[:excess]
                self._buffer = self._buffer[excess:]
            should_flush = len(self._buffer) >= self.batch_max_events

        if overflow:
            self._notify_drop(overflow, "buffer_overflow")
        return should_flush

    def _next_chunk(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._buffer[: self.batch_max_events]

    def _remove_handled(self, chunk: list[dict[str, Any]], handled: int) -> None:
        if handled <= 0:
            return
        handled_ids = {ev["event_id"] for ev in chunk[:handled]}
        with self._lock:
            self._buffer = [ev for ev in self._buffer if ev["event_id"] not in handled_ids]

    def _build_request(self, events_to_send: list[dict[str, Any]]) -> tuple[str, dict, dict]:
        batch = {
            "schema_version": "1.0",
            "batch_id": str(uuid.uuid4()),
            "app": self.app_name,
            "sent_at": dt.datetime.now(dt.UTC).isoformat(),
            "events": events_to_send,
        }
        url = f"{self.engine_url}/v1/events"
        headers = {
            "Authorization": f"Bearer {self.api_token}",
            "Content-Type": "application/json",
        }
        return url, batch, headers


class AuditClient(_BaseAuditClient):
    """Client synchrone d'envoi d'événements vers le moteur deedbook.

    Contrat : zéro plantage hôte - aucune exception ne remonte vers l'application hôte.
    """

    def __init__(
        self,
        engine_url: str,
        api_token: str,
        *,
        app_name: str = "app",
        http_client: httpx.Client | None = None,
        batch_max_events: int = 100,
        max_buffer_events: int = 10_000,
        send_timeout: float = 2.0,
        on_drop: Callable[[list[dict[str, Any]], str], None] | None = None,
    ) -> None:
        super().__init__(
            engine_url,
            api_token,
            app_name=app_name,
            batch_max_events=batch_max_events,
            max_buffer_events=max_buffer_events,
            on_drop=on_drop,
        )
        self._flush_lock = threading.Lock()
        self._http = http_client or httpx.Client(timeout=send_timeout)

    def emit(self, event: dict[str, Any] | Any) -> None:
        """Enfile un événement d'audit.

        Garantie : ne lève JAMAIS d'exception vers l'application hôte.
        """
        try:
            if self._enqueue(event):
                self.flush()
        except Exception as exc:
            logger.error("deedbook_sdk.emit a intercepté une erreur : %s", exc)

    def _send_chunk(self, events_to_send: list[dict[str, Any]]) -> int:
        """Envoie un sous-lot et retourne le nombre d'événements traités en tête de lot."""
        url, batch, headers = self._build_request(events_to_send)
        response = self._http.post(url, json=batch, headers=headers)
        code = response.status_code

        if code == 202:
            return len(events_to_send)

        if code == 413:
            if len(events_to_send) > 1:
                mid = len(events_to_send) // 2
                left_handled = self._send_chunk(events_to_send[:mid])
                if left_handled < mid:
                    return left_handled
                return left_handled + self._send_chunk(events_to_send[mid:])
            self._notify_drop(events_to_send, "http_413_single_event_too_large")
            return 1

        if 400 <= code < 500 and code not in _RETRYABLE_4XX:
            self._notify_drop(events_to_send, f"http_{code}")
            return len(events_to_send)

        logger.warning(
            "deedbook_sdk: échec temporaire HTTP %d, conservé pour réessai : %s",
            code,
            response.text,
        )
        return 0

    def flush(self) -> None:
        """Envoie immédiatement tous les événements en attente vers le moteur.

        Garantie : ne lève JAMAIS d'exception vers l'application hôte.
        """
        try:
            if self.is_disabled:
                return

            with self._flush_lock:
                while True:
                    chunk = self._next_chunk()
                    if not chunk:
                        return
                    handled = self._send_chunk(chunk)
                    self._remove_handled(chunk, handled)
                    if handled < len(chunk):
                        return
        except Exception as exc:
            logger.warning("deedbook_sdk: échec d'envoi du lot : %s", exc)


class AsyncAuditClient(_BaseAuditClient):
    """Client asynchrone (ASGI / FastAPI) d'envoi d'événements vers deedbook.

    Contrat : zéro plantage hôte - aucune exception ne remonte vers l'application hôte.
    """

    def __init__(
        self,
        engine_url: str,
        api_token: str,
        *,
        app_name: str = "app",
        http_client: httpx.AsyncClient | None = None,
        batch_max_events: int = 100,
        max_buffer_events: int = 10_000,
        send_timeout: float = 2.0,
        on_drop: Callable[[list[dict[str, Any]], str], None] | None = None,
    ) -> None:
        super().__init__(
            engine_url,
            api_token,
            app_name=app_name,
            batch_max_events=batch_max_events,
            max_buffer_events=max_buffer_events,
            on_drop=on_drop,
        )
        self._flush_lock: asyncio.Lock | None = None
        self._http = http_client or httpx.AsyncClient(timeout=send_timeout)

    def _get_flush_lock(self) -> asyncio.Lock:
        if self._flush_lock is None:
            self._flush_lock = asyncio.Lock()
        return self._flush_lock

    async def __aenter__(self) -> AsyncAuditClient:
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.flush()
        await self.aclose()

    async def aclose(self) -> None:
        """Ferme le client HTTP asynchrone sous-jacent."""
        await self._http.aclose()

    async def emit(self, event: dict[str, Any] | Any) -> None:
        """Enfile un événement d'audit de façon non-bloquante."""
        try:
            if self._enqueue(event):
                await self.flush()
        except Exception as exc:
            logger.error("deedbook_sdk.AsyncAuditClient.emit a intercepté une erreur : %s", exc)

    async def _send_chunk(self, events_to_send: list[dict[str, Any]]) -> int:
        url, batch, headers = self._build_request(events_to_send)
        response = await self._http.post(url, json=batch, headers=headers)
        code = response.status_code

        if code == 202:
            return len(events_to_send)

        if code == 413:
            if len(events_to_send) > 1:
                mid = len(events_to_send) // 2
                left_handled = await self._send_chunk(events_to_send[:mid])
                if left_handled < mid:
                    return left_handled
                return left_handled + await self._send_chunk(events_to_send[mid:])
            self._notify_drop(events_to_send, "http_413_single_event_too_large")
            return 1

        if 400 <= code < 500 and code not in _RETRYABLE_4XX:
            self._notify_drop(events_to_send, f"http_{code}")
            return len(events_to_send)

        logger.warning(
            "deedbook_sdk: échec temporaire HTTP %d, conservé pour réessai : %s",
            code,
            response.text,
        )
        return 0

    async def flush(self) -> None:
        """Envoie immédiatement tous les événements en attente de façon asynchrone."""
        try:
            if self.is_disabled:
                return

            async with self._get_flush_lock():
                while True:
                    chunk = self._next_chunk()
                    if not chunk:
                        return
                    handled = await self._send_chunk(chunk)
                    self._remove_handled(chunk, handled)
                    if handled < len(chunk):
                        return
        except Exception as exc:
            logger.warning("deedbook_sdk: échec d'envoi asynchrone du lot : %s", exc)
