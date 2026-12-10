"""Capa de mitigacion: firewall simulado (por defecto) o firewall real de Windows.

Las reglas son TEMPORALES y REVERSIBLES, como exige el paper:
cada regla tiene un TTL y se revierte automaticamente al expirar.
Todo queda registrado para auditoria.
"""
from __future__ import annotations

import subprocess
import threading
import time
from dataclasses import dataclass, field

from backend.core.config import settings


@dataclass
class FirewallRule:
    rule_id: str
    action: str          # bloqueo_ip | limitacion_tasa | aislamiento_subred
    target_ip: str
    ttl_seconds: float
    created_at: float = field(default_factory=time.time)
    note: str = ""
    active: bool = True

    @property
    def expires_at(self) -> float:
        return self.created_at + self.ttl_seconds

    @property
    def remaining(self) -> float:
        return max(0.0, self.expires_at - time.time())


class Firewall:
    """Firewall con backend seleccionable.

    - "sim": mantiene las reglas en memoria. 100% seguro, no toca el sistema.
    - "windows": crea reglas reales en el Firewall de Windows (netsh advfirewall).
                 Solo se activa si FIREWALL_MODE=windows y hay permisos de admin.
    """

    def __init__(self, mode: str | None = None):
        self.mode = mode or settings.firewall_mode
        self.rules: dict[str, FirewallRule] = {}
        self._lock = threading.Lock()
        self._counter = 0
        self._stop = False
        self._reaper = threading.Thread(target=self._expire_loop, daemon=True)
        self._reaper.start()

    # ---- API publica -----------------------------------------------------
    def apply(self, action: str, target_ip: str, ttl_seconds: float, note: str = "") -> FirewallRule:
        with self._lock:
            self._counter += 1
            rule_id = f"FW-{self._counter:04d}"
            rule = FirewallRule(rule_id, action, target_ip, ttl_seconds, note=note)
            self.rules[rule_id] = rule
        if self.mode == "windows":
            self._apply_windows(rule)
        return rule

    def revert(self, rule_id: str) -> bool:
        with self._lock:
            rule = self.rules.get(rule_id)
            if not rule or not rule.active:
                return False
            rule.active = False
        if self.mode == "windows":
            self._revert_windows(rule)
        return True

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            return any(
                r.active and r.target_ip == ip and r.action in ("bloqueo_ip", "aislamiento_subred")
                for r in self.rules.values()
            )

    def active_rules(self) -> list[dict]:
        with self._lock:
            return [
                {
                    "rule_id": r.rule_id,
                    "action": r.action,
                    "target_ip": r.target_ip,
                    "remaining": round(r.remaining, 1),
                    "note": r.note,
                }
                for r in self.rules.values()
                if r.active
            ]

    def stop(self) -> None:
        self._stop = True

    # ---- internos --------------------------------------------------------
    def _expire_loop(self) -> None:
        while not self._stop:
            now = time.time()
            to_revert = []
            with self._lock:
                for rule in self.rules.values():
                    if rule.active and now >= rule.expires_at:
                        to_revert.append(rule.rule_id)
            for rid in to_revert:
                self.revert(rid)
            time.sleep(0.5)

    def _apply_windows(self, rule: FirewallRule) -> None:
        # Bloqueo real de entrada desde la IP. Requiere privilegios de admin.
        name = f"AgenteIA_{rule.rule_id}"
        try:
            subprocess.run(
                [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={name}", "dir=in", "action=block",
                    f"remoteip={rule.target_ip}",
                ],
                check=False, capture_output=True, timeout=10,
            )
        except Exception:
            pass

    def _revert_windows(self, rule: FirewallRule) -> None:
        name = f"AgenteIA_{rule.rule_id}"
        try:
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
                check=False, capture_output=True, timeout=10,
            )
        except Exception:
            pass
