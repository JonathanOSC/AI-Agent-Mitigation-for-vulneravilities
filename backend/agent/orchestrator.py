"""Orquestador del Agente Autonomo.

Ejecuta el ciclo continuo del paper en ventanas de N segundos:
    Ingesta -> (ReAct) Clasificacion -> Validacion Dual -> Accion -> Verificacion
Registra cada incidente en una bitacora JSONL y publica eventos en vivo
para que el frontend los visualice.
"""
from __future__ import annotations

import json
import threading
import time
from collections import deque

from backend.agent.action import ActionModule
from backend.agent.cognitive import PolicyGuard, Reasoner
from backend.agent.firewall import Firewall
from backend.agent.ingestion import WindowBuffer
from backend.agent.metrics import MetricsTracker
from backend.core.config import AUDIT_LOG, settings
from backend.core.models import (
    ActionType,
    Incident,
    SecurityEvent,
    Severity,
    ThreatClass,
)


class Agent:
    def __init__(self):
        self.buffer = WindowBuffer()
        self.reasoner = Reasoner()
        self.policy = PolicyGuard()
        self.firewall = Firewall()
        self.action = ActionModule(self.firewall)
        self.metrics = MetricsTracker()

        self._running = False
        self._thread: threading.Thread | None = None
        self._inc_counter = 0

        # buffers para streaming al frontend
        self.recent_incidents: deque[dict] = deque(maxlen=50)
        self.live_log: deque[dict] = deque(maxlen=200)
        self._lock = threading.Lock()

        # marca temporal del primer evento de ataque de la ventana actual
        # usada para calcular MTTC desde el inicio del ataque
        self._attack_started_at: dict[str, float] = {}

    # ---- ingesta de eventos ---------------------------------------------
    def emit_event(self, ev: SecurityEvent):
        self.buffer.ingest(ev)
        # registra el inicio de un ataque por tipo (para MTTC)
        from backend.core.models import EventType
        key = ev.event_type.value
        if key not in self._attack_started_at and ev.event_type in (
            EventType.SSH_LOGIN_FAIL, EventType.TCP_SYN,
            EventType.ICMP, EventType.FILE_MODIFIED,
        ):
            self._attack_started_at[key] = ev.timestamp
        self._push_live({
            "ts": ev.timestamp,
            "kind": "event",
            "event_type": ev.event_type.value,
            "src_ip": ev.src_ip,
            "signature": ev.signature,
            "detail": ev.detail,
        })

    # ---- ciclo principal -------------------------------------------------
    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False

    def shutdown(self):
        """Apagado completo: detiene el ciclo y revierte TODAS las reglas de
        firewall para no dejar bloqueos huerfanos en el sistema."""
        self._running = False
        reverted = self.firewall.revert_all()
        self.firewall.stop()  # detiene el hilo reaper (revert_all ya limpio las reglas)
        return reverted

    def _loop(self):
        while self._running:
            time.sleep(settings.window_seconds)
            try:
                self._process_window()
            except Exception as exc:  # nunca matar el hilo del agente
                self._push_live({"ts": time.time(), "kind": "error", "detail": str(exc)})

    def _process_window(self):
        events, start, end = self.buffer.pop_window()
        if not events:
            return

        # 1) Clasificacion (ReAct: Gemini o local)
        result = self.reasoner.classify(events)
        threat = ThreatClass(result["threat_class"])
        severity = Severity(result["severity"])
        src_ip = result.get("src_ip", "") or ""

        self._inc_counter += 1
        incident = Incident(
            incident_id=f"INC-{self._inc_counter:03d}",
            window_start=start, window_end=end,
            threat_class=threat, severity=severity,
            confidence=float(result.get("confidence", 0.0)),
            src_ip=src_ip,
            reasoning=result.get("reasoning", ""),
            engine=result.get("engine", "local"),
            event_count=len(events),
        )

        # 2) Validacion dual (mente de politicas)
        action, ttl, approved, note = self.policy.decide(threat, src_ip)
        incident.policy_approved = approved
        incident.policy_note = note
        incident.action = action

        # 3) Accion de mitigacion
        if approved and action != ActionType.NONE:
            _, detail = self.action.execute(
                action, src_ip, ttl, note,
                incident_id=incident.incident_id, threat=threat.value,
            )
            incident.action_detail = detail
            # 4) Verificacion post-mitigacion
            ok, vnote = self.action.verify(action, src_ip)
            incident.verified = ok
            incident.verification_note = vnote
        else:
            incident.action_detail = "Sin accion ejecutada."
            incident.verified = approved
            incident.verification_note = note if not approved else "No requiere mitigacion."

        # MTTC: desde el inicio del ataque hasta la contencion
        incident.mttc_seconds = self._compute_mttc(threat, end)

        self._register(incident)

    def _compute_mttc(self, threat: ThreatClass, contained_at: float) -> float:
        from backend.core.models import EventType
        key_map = {
            ThreatClass.BRUTE_FORCE: EventType.SSH_LOGIN_FAIL.value,
            ThreatClass.DOS: EventType.TCP_SYN.value,
            ThreatClass.RANSOMWARE: EventType.FILE_MODIFIED.value,
        }
        key = key_map.get(threat)
        if not key:
            return 0.0
        started = self._attack_started_at.pop(key, None)
        # limpia tambien el otro tipo de DoS
        if threat == ThreatClass.DOS:
            self._attack_started_at.pop(EventType.ICMP.value, None)
        if started is None:
            return 0.0
        return round(max(0.0, contained_at - started), 2)

    # ---- registro y auditoria -------------------------------------------
    def _register(self, incident: Incident):
        record = incident.model_dump()
        record["threat_class"] = incident.threat_class.value
        record["severity"] = incident.severity.value
        record["action"] = incident.action.value

        with self._lock:
            self.recent_incidents.appendleft(record)
        self._push_live({"ts": time.time(), "kind": "incident", **record})

        # bitacora JSONL para auditoria forense
        with open(AUDIT_LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def _push_live(self, item: dict):
        with self._lock:
            self.live_log.appendleft(item)

    # ---- lecturas para la API -------------------------------------------
    def snapshot(self) -> dict:
        with self._lock:
            return {
                "running": self._running,
                "llm_enabled": settings.llm_enabled,
                "engine": "gemini" if self.reasoner.gemini.available else "local",
                "firewall_mode": self.firewall.mode,
                "window_seconds": settings.window_seconds,
                "whitelist": list(self.policy.whitelist),
                "buffer_size": self.buffer.size(),
                "active_rules": self.firewall.active_rules(),
                "blocked_ips": self._blocked_ips(),
                "recent_incidents": list(self.recent_incidents)[:20],
                "live_log": list(self.live_log)[:40],
            }

    def _blocked_ips(self) -> list[dict]:
        """IPs actualmente bloqueadas/aisladas, con su estado de SO y tiempo restante."""
        out = []
        for r in self.firewall.active_rules():
            if r["action"] in ("bloqueo_ip", "aislamiento_subred", "limitacion_tasa"):
                out.append({
                    "ip": r["target_ip"],
                    "action": r["action"],
                    "remaining": r["remaining"],
                    "os_status": r.get("os_status", ""),
                })
        return out
