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

app = FastAPI(title="Agente IA - Respuesta a Incidentes", version="1.0.0")

agent = Agent()
honeypot = Honeypot(on_event=agent.emit_event)
simulator = AttackSimulator(emit=agent.emit_event)


@app.on_event("startup")
def _startup():
    agent.start()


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
    }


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
def attack_ransom(req: AttackRequest):
    simulator.ransomware(files=req.intensity or 30)
    return {"launched": "Ransomware (simulado)", "files": req.intensity or 30}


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


# ---- frontend ------------------------------------------------------------
@app.get("/")
def index():
    return FileResponse(FRONTEND_DIR / "index.html")


app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")
