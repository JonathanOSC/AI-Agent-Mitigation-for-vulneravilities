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
        # Instante del ultimo pop_window. La proxima ventana cubre TODO lo
        # ocurrido desde aqui, no solo los ultimos N segundos: asi una rafaga
        # (p. ej. ransomware) que sucede al principio del intervalo de sueño
        # del agente no se pierde por quedar fuera de la ventana.
        self._last_pop: float = time.time()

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
        """Extrae y CONSUME todos los eventos acumulados desde el ultimo pop.

        La ventana va desde el pop anterior hasta ahora. Se consumen (se
        eliminan del buffer) para no procesarlos dos veces y para que ninguna
        rafaga quede fuera por un desfase temporal con el ciclo del agente.
        """
        now = time.time()
        with self._lock:
            start = self._last_pop
            # margen de seguridad: no descartamos nada anterior al inicio por
            # pequeños desfases de reloj; tomamos todo lo que haya en el buffer.
            window = list(self._events)
            self._events.clear()
            self._last_pop = now
        return window, start, now

    def size(self) -> int:
        with self._lock:
            return len(self._events)
