"""API del Agente Autonomo de Respuesta a Incidentes.

FastAPI expone el control del agente, el lanzamiento de ataques en el entorno
controlado, la telemetria en vivo y las metricas. Tambien sirve el frontend.
"""
from __future__ import annotations

import json

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from backend.agent.orchestrator import Agent
from backend.core.config import AUDIT_LOG, FRONTEND_DIR, settings
from backend.evaluation import run_campaign
from backend.simulator.attacks import AttackSimulator
from backend.simulator.honeypot import Honeypot
from backend.sensor.netmon import NetworkSensor
from backend.sensor.ssh_honeypot import SSHHoneypot

app = FastAPI(title="Agente IA - Respuesta a Incidentes", version="1.0.0")

agent = Agent()
honeypot = Honeypot(on_event=agent.emit_event)
simulator = AttackSimulator(emit=agent.emit_event)
sensor = NetworkSensor(emit=agent.emit_event, server_port=settings.server_port)
ssh_honeypot = SSHHoneypot(emit=agent.emit_event, port=settings.ssh_honeypot_port)


@app.on_event("startup")
def _startup():
    # Limpia reglas huerfanas de una ejecucion anterior (si el server se cerro de golpe).
    agent.firewall.cleanup_stale_os_rules()
    agent.start()
    # Arranca el sensor de red real solo si esta activado en .env.
    if settings.network_sensor_enabled:
        sensor.start()
    if settings.ssh_honeypot_enabled:
        ssh_honeypot.start()


@app.on_event("shutdown")
def _shutdown():
    # Revierte TODAS las reglas de firewall para no dejar bloqueos huerfanos.
    sensor.stop()
    ssh_honeypot.stop()
    agent.shutdown()


# ---- modelos de peticion -------------------------------------------------
class AttackRequest(BaseModel):
    intensity: int | None = None
    # Si True (por defecto), el ataque usa la IP real del PC que hace la peticion,
    # de modo que el agente bloquea al atacante real. Si False, usa la IP del paper
    # (util para la demo 100% local).
    use_real_ip: bool = True


def _client_ip(request: Request, req: AttackRequest) -> str | None:
    """Devuelve la IP a usar como origen del ataque, o None para la del paper."""
    if not req.use_real_ip:
        return None
    ip = request.client.host if request.client else None
    # IPv6 loopback -> normaliza a IPv4 loopback para que la whitelist funcione
    if ip in ("::1", "127.0.0.1"):
        return "127.0.0.1"
    return ip


# ---- estado y configuracion ---------------------------------------------
@app.get("/api/status")
def status():
    return agent.snapshot()


@app.get("/api/config")
def config():
    return {
        "llm_enabled": settings.llm_enabled,
        "gemini_model": settings.gemini_model if settings.llm_enabled else None,
        "firewall_mode": settings.firewall_mode,
        "window_seconds": settings.window_seconds,
        "whitelist": settings.whitelist,
        "ttl": {
            "brute_force": settings.ttl_brute_force,
            "dos": settings.ttl_dos,
            "ransomware": settings.ttl_ransomware,
        },
        "telegram_enabled": settings.telegram_enabled,
        "network_sensor": sensor.snapshot(),
        "ssh_honeypot": ssh_honeypot.snapshot(),
    }


@app.post("/api/telegram/test")
def telegram_test():
    """Envia un mensaje de prueba a Telegram para verificar la configuracion."""
    if not settings.telegram_enabled:
        return JSONResponse(
            status_code=400,
            content={"ok": False, "detail": "Telegram no configurado: define TELEGRAM_BOT_TOKEN y TELEGRAM_CHAT_ID en .env"},
        )
    agent.action.notifier.notify(
        "\U0001F6E1 <b>Prueba de notificacion</b>\nEl agente de respuesta a incidentes esta conectado a este chat."
    )
    return {"ok": True, "detail": "Mensaje de prueba enviado a Telegram."}


# ---- control del agente --------------------------------------------------
@app.post("/api/agent/start")
def agent_start():
    agent.start()
    return {"running": True}


@app.post("/api/agent/stop")
def agent_stop():
    agent.stop()
    return {"running": False}


# ---- lanzamiento de ataques ----------------------------------------------
@app.post("/api/attack/brute_force")
def attack_brute(req: AttackRequest, request: Request):
    ip = _client_ip(request, req)
    simulator.brute_force(intensity=req.intensity or 150, src_ip=ip)
    return {"launched": "Fuerza Bruta SSH", "intensity": req.intensity or 150, "src_ip": ip or "192.168.10.10"}


@app.post("/api/attack/dos")
def attack_dos(req: AttackRequest, request: Request):
    ip = _client_ip(request, req)
    simulator.dos(intensity=req.intensity or 300, src_ip=ip)
    return {"launched": "DoS SYN/ICMP", "intensity": req.intensity or 300, "src_ip": ip or "192.168.10.10"}


@app.post("/api/attack/ransomware")
def attack_ransom(req: AttackRequest, request: Request):
    # Atribuye los eventos de integridad a la IP real del atacante, de modo
    # que el agente pueda aislar/alertar a esa maquina (no a la victima).
    ip = _client_ip(request, req)
    honeypot.attribute(ip)
    simulator.ransomware(files=req.intensity or 30)
    return {"launched": "Ransomware (simulado)", "files": req.intensity or 30, "src_ip": ip or "10.0.10.10"}


@app.post("/api/attack/benign")
def attack_benign(req: AttackRequest):
    simulator.benign(requests=req.intensity or 8)
    return {"launched": "Trafico benigno", "requests": req.intensity or 8}


@app.post("/api/honeypot/restore")
def honeypot_restore():
    simulator.restore_honeypot()
    honeypot.seed_decoys()
    return {"restored": True}


# ---- auditoria y metricas ------------------------------------------------
@app.get("/api/audit")
def audit(limit: int = 100):
    if not AUDIT_LOG.exists():
        return {"records": []}
    lines = AUDIT_LOG.read_text(encoding="utf-8").strip().splitlines()
    records = [json.loads(ln) for ln in lines[-limit:]]
    return {"records": list(reversed(records))}


@app.post("/api/evaluate")
def evaluate():
    return run_campaign()


# ---- autoconsulta de bloqueo (para el lado atacante) ---------------------
@app.get("/api/me")
def me(request: Request):
    """Indica si la IP que hace esta peticion esta bloqueada por el agente.

    Nota: en modo 'windows', si el bloqueo real ya corto el trafico de esa IP,
    esta peticion no llegara (el navegador vera un error de red), y el frontend
    interpretara esa perdida de conexion como un bloqueo efectivo.
    """
    ip = request.client.host if request.client else ""
    if ip in ("::1", "127.0.0.1"):
        ip = "127.0.0.1"
    blocked = agent.firewall.is_blocked(ip)
    rule = None
    for r in agent.firewall.active_rules():
        if r["target_ip"] == ip and r["action"] in ("bloqueo_ip", "aislamiento_subred", "limitacion_tasa"):
            rule = r
            break
    return {"ip": ip, "blocked": blocked, "rule": rule}


# ---- frontend ------------------------------------------------------------
@app.get("/")
def index():
    return FileResponse(FRONTEND_DIR / "index.html")


app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")
