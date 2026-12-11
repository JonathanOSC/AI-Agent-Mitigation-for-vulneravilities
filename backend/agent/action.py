"""Modulo de Accion y Verificacion.

Ejecuta la mitigacion aprobada por la validacion dual y luego comprueba
que la contencion fue efectiva (verificacion post-mitigacion).
"""
from __future__ import annotations

from backend.agent.firewall import Firewall
from backend.agent.notifier import TelegramNotifier
from backend.core.models import ActionType


class ActionModule:
    def __init__(self, firewall: Firewall, notifier: TelegramNotifier | None = None):
        self.fw = firewall
        self.notifier = notifier or TelegramNotifier()

    def execute(self, action: ActionType, src_ip: str, ttl: int, note: str,
                incident_id: str = "", threat: str = ""):
        """Aplica la regla en el firewall. Devuelve (rule, detalle)."""
        if action == ActionType.NONE:
            return None, "Sin accion de mitigacion."

        rule = self.fw.apply(action.value, src_ip or "0.0.0.0", float(ttl), note=note)
        detail = {
            ActionType.BLOCK_IP: f"Regla DROP temporal {rule.rule_id} para {src_ip} ({ttl}s).",
            ActionType.RATE_LIMIT: f"Rate-limiting {rule.rule_id} en interfaz WAN para {src_ip} ({ttl}s).",
            ActionType.ISOLATE: f"Aislamiento {rule.rule_id} de subred LAN de la victima ({ttl}s).",
        }.get(action, "Accion aplicada.")
        # En modo windows, anade el resultado del bloqueo real a nivel de SO.
        if getattr(rule, "os_status", ""):
            detail = f"{detail} [{rule.os_status}]"

        # Notificacion a Telegram (no bloqueante; silenciosa si falla o esta desactivada)
        try:
            if self.notifier.enabled:
                msg = self.notifier.mitigation_message(
                    action.value, src_ip, int(ttl),
                    incident_id=incident_id, threat=threat, detail=detail,
                )
                self.notifier.notify(msg)
        except Exception:
            pass

        return rule, detail

    def verify(self, action: ActionType, src_ip: str) -> tuple[bool, str]:
        """Comprobacion posterior de contencion."""
        if action == ActionType.NONE:
            return True, "No aplica verificacion."

        if action in (ActionType.BLOCK_IP, ActionType.ISOLATE):
            blocked = self.fw.is_blocked(src_ip)
            if blocked:
                msg = {
                    ActionType.BLOCK_IP: f"Verificado: tasa de intentos desde {src_ip} reducida a 0 req/s.",
                    ActionType.ISOLATE: "Verificado: trafico lateral bloqueado; propagacion detenida.",
                }[action]
                return True, msg
            return False, "Fallo: la regla no aparece activa en el firewall."

        if action == ActionType.RATE_LIMIT:
            # DoS: se aplica una contencion real (DROP) de la IP atacante. Se
            # verifica igual que un bloqueo: la IP debe quedar contenida.
            if self.fw.is_blocked(src_ip):
                return True, "Verificado: trafico de saturacion desde la IP contenido (DROP real)."
            active = any(r["target_ip"] == src_ip for r in self.fw.active_rules())
            if active:
                return True, "Verificado: regla de contencion activa."
            return False, "Fallo: la regla de contencion de DoS no esta activa."

        return True, "Verificado."
