"""Esquemas de datos del agente: eventos normalizados, incidentes y acciones.

Corresponde a la fase "Comprension y Preparacion de los Datos" del paper:
los eventos crudos se normalizan a un esquema JSON estructurado.
"""
from __future__ import annotations

import time
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class ThreatClass(str, Enum):
    NORMAL = "Normal"
    BRUTE_FORCE = "Fuerza Bruta"
    DOS = "DoS"
    RANSOMWARE = "Ransomware"


class Severity(str, Enum):
    NONE = "Ninguna"
    MEDIA = "Media"
    ALTA = "Alta"
    CRITICA = "Critica"


class ActionType(str, Enum):
    NONE = "ninguna"
    BLOCK_IP = "bloqueo_ip"          # regla DROP temporal
    RATE_LIMIT = "limitacion_tasa"   # rate-limiting
    ISOLATE = "aislamiento_subred"   # aislar interfaz LAN de la victima


class EventType(str, Enum):
    SSH_LOGIN_FAIL = "ssh_login_fail"
    SSH_LOGIN_OK = "ssh_login_ok"
    HTTP_REQUEST = "http_request"
    TCP_SYN = "tcp_syn"
    ICMP = "icmp"
    FILE_MODIFIED = "file_modified"   # evento de integridad (honeypot)


class SecurityEvent(BaseModel):
    """Evento normalizado proveniente de IDS/firewall/integridad de archivos."""

    timestamp: float = Field(default_factory=time.time)
    src_ip: str = "0.0.0.0"
    dst_ip: str = "10.0.10.10"
    src_port: int = 0
    dst_port: int = 0
    protocol: str = "TCP"
    event_type: EventType = EventType.HTTP_REQUEST
    signature: str = ""          # firma disparada (estilo Snort)
    detail: str = ""

    def to_record(self) -> dict:
        d = self.model_dump()
        d["event_type"] = self.event_type.value
        return d


class Incident(BaseModel):
    """Resultado del ciclo detectar -> clasificar -> responder -> verificar."""

    incident_id: str
    created_at: float = Field(default_factory=time.time)
    window_start: float = 0.0
    window_end: float = 0.0
    threat_class: ThreatClass = ThreatClass.NORMAL
    severity: Severity = Severity.NONE
    confidence: float = 0.0
    src_ip: str = ""
    reasoning: str = ""              # cadena de pensamiento (ReAct)
    engine: str = "local"           # "local" o "gemini"
    policy_approved: bool = False   # resultado de la validacion dual
    policy_note: str = ""
    action: ActionType = ActionType.NONE
    action_detail: str = ""
    verified: bool = False
    verification_note: str = ""
    mttc_seconds: float = 0.0       # Mean Time To Contain
    event_count: int = 0
