"""Notificador de Telegram.

Envia una alerta a un chat de Telegram cada vez que el agente aplica una regla
de mitigacion (bloqueo de IP, rate-limiting o aislamiento de subred).

Se activa solo si en .env estan definidos TELEGRAM_BOT_TOKEN y TELEGRAM_CHAT_ID.
Si no, queda inactivo y no afecta al resto del sistema.

El envio se hace en un hilo daemon con timeout corto: si Telegram no responde o
falla, NUNCA bloquea ni rompe la mitigacion (tolerancia a fallos). Usa solo la
libreria estandar (urllib), asi no requiere dependencias nuevas.
El token nunca se registra en logs.
"""
from __future__ import annotations

import json
import threading
import urllib.parse
import urllib.request

from backend.core.config import settings

_API_BASE = "https://api.telegram.org"


class TelegramNotifier:
    def __init__(self, token: str | None = None, chat_id: str | None = None):
        self.token = (token if token is not None else settings.telegram_bot_token).strip()
        self.chat_id = (chat_id if chat_id is not None else settings.telegram_chat_id).strip()

    @property
    def enabled(self) -> bool:
        return bool(self.token and self.chat_id)

    def notify(self, text: str) -> None:
        """Envia el mensaje en segundo plano. No bloquea ni lanza excepciones."""
        if not self.enabled:
            return
        t = threading.Thread(target=self._send, args=(text,), daemon=True)
        t.start()

    # ---- interno ---------------------------------------------------------
    def _send(self, text: str) -> None:
        try:
            url = "{0}/bot{1}/sendMessage".format(_API_BASE, self.token)
            data = urllib.parse.urlencode({
                "chat_id": self.chat_id,
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": "true",
            }).encode("utf-8")
            req = urllib.request.Request(url, data=data, method="POST")
            with urllib.request.urlopen(req, timeout=8) as resp:
                resp.read()
        except Exception:
            # silencioso a proposito: una alerta perdida no debe afectar la mitigacion
            pass

    def mitigation_message(
        self, action: str, src_ip: str, ttl: int, incident_id: str = "",
        threat: str = "", detail: str = "",
    ) -> str:
        """Construye el texto HTML de la alerta de mitigacion."""
        pretty = {
            "bloqueo_ip": "Bloqueo de IP",
            "limitacion_tasa": "Rate-limiting",
            "aislamiento_subred": "Aislamiento de subred",
        }.get(action, action)
        lines = ["\U0001F6E1 <b>Mitigacion aplicada</b>"]
        if incident_id:
            lines.append("Incidente: <code>{0}</code>".format(_esc(incident_id)))
        if threat:
            lines.append("Amenaza: <b>{0}</b>".format(_esc(threat)))
        lines.append("Accion: <b>{0}</b>".format(_esc(pretty)))
        lines.append("Objetivo: <code>{0}</code>".format(_esc(src_ip or "interfaz")))
        lines.append("TTL: {0}s".format(int(ttl)))
        if detail:
            lines.append("Detalle: {0}".format(_esc(detail)))
        return "\n".join(lines)


def _esc(s: str) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
