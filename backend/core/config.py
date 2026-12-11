"""Carga de configuracion desde variables de entorno (.env).

Toda la configuracion del agente vive aqui. No hay secretos en el codigo:
la clave de Gemini se lee del entorno y nunca se registra en logs.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

# Rutas base del proyecto
BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
DATA_DIR = PROJECT_ROOT / "data"
HONEYPOT_DIR = DATA_DIR / "honeypot"
AUDIT_LOG = DATA_DIR / "audit.jsonl"
FRONTEND_DIR = PROJECT_ROOT / "frontend"

# Carga .env si existe (no falla si no existe)
load_dotenv(PROJECT_ROOT / ".env")


def _csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _ttl(env_var: str, default: int) -> int:
    """Lee un TTL (segundos) desde el entorno. Si falta, esta vacio, no es
    numerico o no es positivo, usa el valor por defecto."""
    raw = os.getenv(env_var, "").strip()
    if not raw:
        return default
    try:
        value = int(float(raw))
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


@dataclass
class Settings:
    gemini_api_key: str = field(default_factory=lambda: os.getenv("GEMINI_API_KEY", "").strip())
    gemini_model: str = field(default_factory=lambda: os.getenv("GEMINI_MODEL", "gemini-1.5-flash").strip())
    firewall_mode: str = field(default_factory=lambda: os.getenv("FIREWALL_MODE", "sim").strip().lower())
    window_seconds: float = field(default_factory=lambda: float(os.getenv("WINDOW_SECONDS", "5")))
    whitelist: list[str] = field(
        default_factory=lambda: _csv(os.getenv("WHITELIST", "127.0.0.1,192.168.10.20,10.0.10.1"))
    )
    # TTL (segundos) de cada mitigacion. Configurable via .env; por defecto, los
    # valores del paper. Un valor invalido o no positivo cae al valor por defecto.
    ttl_brute_force: int = field(default_factory=lambda: _ttl("TTL_BRUTE_FORCE", 300))
    ttl_dos: int = field(default_factory=lambda: _ttl("TTL_DOS", 180))
    ttl_ransomware: int = field(default_factory=lambda: _ttl("TTL_RANSOMWARE", 600))
    # Notificaciones a Telegram. Se activan solo si hay token y chat id.
    telegram_bot_token: str = field(default_factory=lambda: os.getenv("TELEGRAM_BOT_TOKEN", "").strip())
    telegram_chat_id: str = field(default_factory=lambda: os.getenv("TELEGRAM_CHAT_ID", "").strip())
    # Puerto del panel web. Se excluye del bloqueo real en modo windows para
    # que la maquina atacante siga pudiendo ver la pantalla de bloqueo (/api/me),
    # igual que en modo sim, aunque el resto de su trafico quede cortado.
    server_port: int = field(default_factory=lambda: _ttl("SERVER_PORT", 8000))

    @property
    def llm_enabled(self) -> bool:
        return bool(self.gemini_api_key)

    @property
    def telegram_enabled(self) -> bool:
        return bool(self.telegram_bot_token and self.telegram_chat_id)

    def ensure_dirs(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        HONEYPOT_DIR.mkdir(parents=True, exist_ok=True)


settings = Settings()
settings.ensure_dirs()
