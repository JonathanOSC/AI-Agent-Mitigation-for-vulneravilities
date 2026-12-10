"""Modulo de Ingesta y Normalizacion.

Recibe eventos crudos de las distintas fuentes (IDS simulado, firewall,
monitor de integridad del honeypot), elimina duplicados y los agrupa en
ventanas deslizantes de N segundos (paper: 5s) en formato JSON estructurado.
"""
from __future__ import annotations

import threading
import time
from collections import deque

from backend.core.config import settings
from backend.core.models import SecurityEvent


class WindowBuffer:
    """Buffer de eventos con ventanas temporales y deduplicacion."""

    def __init__(self, window_seconds: float | None = None):
        self.window_seconds = window_seconds or settings.window_seconds
        self._events: deque[SecurityEvent] = deque()
        self._lock = threading.Lock()
        self._seen: dict[str, float] = {}  # firma -> ultimo visto (dedup)

    def _dedup_key(self, ev: SecurityEvent) -> str:
        # Incluye 'detail' para no colapsar eventos distintos que comparten
        # ip/tipo/firma (p. ej. cada archivo cifrado es un evento propio).
        return f"{ev.src_ip}|{ev.event_type.value}|{ev.signature}|{ev.detail}|{round(ev.timestamp, 3)}"

    def ingest(self, ev: SecurityEvent) -> bool:
        """Agrega un evento. Devuelve False si se descarta por duplicado exacto."""
        key = self._dedup_key(ev)
        with self._lock:
            last = self._seen.get(key)
            if last is not None and (ev.timestamp - last) < 0.01:
                return False
            self._seen[key] = ev.timestamp
            self._events.append(ev)
            # limpia huellas viejas
            cutoff = ev.timestamp - (self.window_seconds * 4)
            self._seen = {k: v for k, v in self._seen.items() if v >= cutoff}
        return True

    def pop_window(self) -> tuple[list[SecurityEvent], float, float]:
        """Extrae todos los eventos dentro de la ventana mas reciente."""
        now = time.time()
        start = now - self.window_seconds
        with self._lock:
            window = [e for e in self._events if e.timestamp >= start]
            # conserva solo lo que aun puede pertenecer a futuras ventanas
            self._events = deque(e for e in self._events if e.timestamp >= start)
        return window, start, now

    def size(self) -> int:
        with self._lock:
            return len(self._events)
