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
    os_status: str = ""   # resultado del bloqueo real a nivel de SO (modo windows)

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

    # Acciones que implican que la IP objetivo esta efectivamente contenida
    # (bloqueada/aislada/limitada). Se usan para is_blocked() y para decidir
    # que reglas se aplican de verdad en el Firewall de Windows.
    _BLOCKING_ACTIONS = ("bloqueo_ip", "aislamiento_subred", "limitacion_tasa")

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            return any(
                r.active and r.target_ip == ip and r.action in self._BLOCKING_ACTIONS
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
                    "os_status": r.os_status,
                }
                for r in self.rules.values()
                if r.active
            ]

    def revert_all(self) -> int:
        """Revierte TODAS las reglas activas. Se llama al apagar el servidor
        para no dejar bloqueos huerfanos en el Firewall de Windows."""
        with self._lock:
            ids = [rid for rid, r in self.rules.items() if r.active]
        for rid in ids:
            self.revert(rid)
        return len(ids)

    def cleanup_stale_os_rules(self) -> None:
        """Borra reglas 'AgenteIA_FW-*' que hayan quedado de una ejecucion previa
        (p. ej. si el servidor se cerro de golpe sin revertirlas). Solo en modo
        windows y solo afecta a reglas creadas por este agente; NO toca la regla
        del puerto (AgenteIA_Servidor_8000)."""
        if self.mode != "windows":
            return
        try:
            result = subprocess.run(
                ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
                check=False, capture_output=True, text=True, timeout=15,
            )
            names = set()
            for line in (result.stdout or "").splitlines():
                line = line.strip()
                # Las lineas de nombre vienen como "Rule Name:  AgenteIA_FW-0001"
                if ":" in line and "AgenteIA_FW-" in line:
                    names.add("AgenteIA_FW-" + line.split("AgenteIA_FW-", 1)[1].strip())
            for name in names:
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
                    check=False, capture_output=True, timeout=10,
                )
        except Exception:
            pass

    def stop(self) -> None:
        self._stop = True
        # Al detener el firewall, revierte todo lo que siga activo.
        self.revert_all()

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

    @staticmethod
    def _block_ports_excluding(panel_port: int) -> str:
        """Devuelve el rango de puertos TCP a bloquear, excluyendo el puerto
        del panel web (para no cortar el acceso al dashboard de la victima/
        atacante). Formato aceptado por netsh: "1-7999,8001-65535"."""
        p = int(panel_port)
        if p <= 1:
            return "2-65535"
        if p >= 65535:
            return "1-65534"
        return f"1-{p - 1},{p + 1}-65535"

    def _apply_windows(self, rule: FirewallRule) -> None:
        # Bloqueo real de entrada desde la IP. Requiere privilegios de admin.
        ip = rule.target_ip
        # Solo tiene sentido un bloqueo real por IP de origen con una IP valida.
        if not ip or ip in ("0.0.0.0", "::", "10.0.10.10"):
            rule.os_status = "omitido: sin IP de origen real que bloquear"
            return

        base = f"AgenteIA_{rule.rule_id}"
        # Se crean DOS reglas para cortar el trafico del atacante de verdad sin
        # dejar fuera el panel web:
        #   1) TCP en todos los puertos MENOS el del panel -> corta SSH, HTTP de
        #      ataque y SYN flood, pero deja vivo el dashboard para que la maquina
        #      atacante siga viendo la pantalla de bloqueo (/api/me).
        #   2) ICMPv4 -> corta el ping desde esa IP (prueba visible del bloqueo).
        local_ports = self._block_ports_excluding(settings.server_port)
        specs = [
            (f"{base}-tcp", ["protocol=TCP", f"localport={local_ports}"]),
            (f"{base}-icmp", ["protocol=icmpv4"]),
        ]
        results = []
        try:
            for name, extra in specs:
                r = subprocess.run(
                    [
                        "netsh", "advfirewall", "firewall", "add", "rule",
                        f"name={name}", "dir=in", "action=block",
                        *extra, f"remoteip={ip}",
                    ],
                    check=False, capture_output=True, text=True, timeout=10,
                )
                results.append(r)
        except FileNotFoundError:
            rule.os_status = "FALLO: netsh no disponible (no es Windows?)"
            return
        except Exception as exc:
            rule.os_status = f"FALLO: {exc}"
            return

        if all(r.returncode == 0 for r in results):
            kind = {
                "bloqueo_ip": "bloqueo real",
                "aislamiento_subred": "aislamiento real",
                "limitacion_tasa": "contencion real (DROP por saturacion)",
            }.get(rule.action, "bloqueo real")
            rule.os_status = f"aplicado: {kind} de {ip} (TCP + ICMP/ping) en Firewall de Windows"
        else:
            err = ""
            for r in results:
                if r.returncode != 0:
                    err = (r.stderr or r.stdout or "").strip()
                    break
            low = err.lower()
            if "elevation" in low or "requested operation requires" in low or "acceso" in low or "denied" in low:
                rule.os_status = "FALLO: se requieren permisos de administrador (ejecuta el servidor como admin)"
            else:
                rule.os_status = f"FALLO: netsh devolvio codigo distinto de 0: {err[:120]}"

    def _revert_windows(self, rule: FirewallRule) -> None:
        base = f"AgenteIA_{rule.rule_id}"
        for name in (f"{base}-tcp", f"{base}-icmp"):
            try:
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
                    check=False, capture_output=True, timeout=10,
                )
            except Exception:
                pass
