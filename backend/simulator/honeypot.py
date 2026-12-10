"""Honeypot: directorio trampa monitoreado para detectar cifrado anomalo.

Crea archivos senuelo y vigila modificaciones/renombrados masivos, que es la
firma de un ransomware. Cada modificacion genera un evento de integridad.
"""
from __future__ import annotations

import os
import threading
import time

from backend.core.config import HONEYPOT_DIR
from backend.core.models import EventType, SecurityEvent

DECOY_COUNT = 30


class Honeypot:
    def __init__(self, on_event=None):
        self.dir = HONEYPOT_DIR
        self.on_event = on_event
        self._snapshot: dict[str, float] = {}
        self._lock = threading.Lock()
        self._stop = False
        self.seed_decoys()
        self._watcher = threading.Thread(target=self._watch_loop, daemon=True)
        self._watcher.start()

    def seed_decoys(self) -> None:
        """Crea archivos senuelo si no existen."""
        self.dir.mkdir(parents=True, exist_ok=True)
        existing = [f for f in os.listdir(self.dir) if f.startswith("documento_")]
        for i in range(len(existing), DECOY_COUNT):
            path = self.dir / f"documento_{i:03d}.txt"
            path.write_text(f"Archivo senuelo {i} - contenido legitimo de la victima.\n")
        self._snapshot = self._scan()

    def _scan(self) -> dict[str, float]:
        snap = {}
        if not self.dir.exists():
            return snap
        for name in os.listdir(self.dir):
            p = self.dir / name
            try:
                snap[name] = p.stat().st_mtime
            except OSError:
                continue
        return snap

    def _watch_loop(self) -> None:
        while not self._stop:
            time.sleep(0.15)
            current = self._scan()
            with self._lock:
                old = self._snapshot
                self._snapshot = current
            # archivos nuevos o con mtime cambiado => modificacion
            changed = []
            for name, mtime in current.items():
                if name not in old or old[name] != mtime:
                    changed.append(name)
            # archivos desaparecidos (renombrados a .locked) => tambien cuenta
            for name in old:
                if name not in current:
                    changed.append(name)
            if changed and self.on_event:
                for name in changed:
                    self.on_event(
                        SecurityEvent(
                            src_ip="10.0.10.10",
                            dst_ip="10.0.10.10",
                            event_type=EventType.FILE_MODIFIED,
                            signature="FILE-INTEGRITY cifrado/renombrado anomalo",
                            detail=f"archivo: {name}",
                        )
                    )

    def stop(self) -> None:
        self._stop = True
