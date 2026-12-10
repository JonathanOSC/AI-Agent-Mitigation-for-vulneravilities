"""Campana experimental de evaluacion (fase Evaluacion del paper).

Ejecuta 30 episodios de ataque (10 por escenario) + 15 ventanas de trafico
benigno, de forma acelerada, y mide la clasificacion del agente contra la
etiqueta real para construir la matriz de confusion y el MTTC.

Se ejecuta en un Agent dedicado y sincronico para no interferir con el ciclo
en vivo del frontend.
"""
from __future__ import annotations

import time

from backend.agent.cognitive import PolicyGuard, Reasoner
from backend.agent.metrics import MetricsTracker
from backend.core.models import EventType, SecurityEvent, ThreatClass

ATTACKER_IP = "192.168.10.10"
LEGIT_IP = "192.168.10.20"


def _brute_events(n: int = 140) -> list[SecurityEvent]:
    t = time.time()
    return [
        SecurityEvent(src_ip=ATTACKER_IP, dst_ip="10.0.10.10", dst_port=22,
                      event_type=EventType.SSH_LOGIN_FAIL,
                      signature="SSH-BRUTE", timestamp=t + i * 0.001)
        for i in range(n)
    ]


def _dos_events(n: int = 280) -> list[SecurityEvent]:
    t = time.time()
    out = []
    for i in range(n):
        syn = i % 10 < 6
        out.append(SecurityEvent(
            src_ip=ATTACKER_IP, dst_ip="10.0.10.10",
            event_type=EventType.TCP_SYN if syn else EventType.ICMP,
            protocol="TCP" if syn else "ICMP",
            signature="DOS flood", timestamp=t + i * 0.001))
    return out


def _ransom_events(n: int = 30) -> list[SecurityEvent]:
    t = time.time()
    return [
        SecurityEvent(src_ip="10.0.10.10", dst_ip="10.0.10.10",
                      event_type=EventType.FILE_MODIFIED,
                      signature="FILE-INTEGRITY", timestamp=t + i * 0.001)
        for i in range(n)
    ]


def _benign_events(n: int = 6) -> list[SecurityEvent]:
    t = time.time()
    return [
        SecurityEvent(src_ip=LEGIT_IP, dst_ip="10.0.10.10", dst_port=80,
                      event_type=EventType.HTTP_REQUEST,
                      timestamp=t + i * 0.1)
        for i in range(n)
    ]


def run_campaign(episodes_per_class: int = 10, benign_windows: int = 15) -> dict:
    reasoner = Reasoner()
    metrics = MetricsTracker()

    plan = (
        [(ThreatClass.BRUTE_FORCE, _brute_events)] * episodes_per_class
        + [(ThreatClass.DOS, _dos_events)] * episodes_per_class
        + [(ThreatClass.RANSOMWARE, _ransom_events)] * episodes_per_class
        + [(ThreatClass.NORMAL, _benign_events)] * benign_windows
    )

    for real_class, gen in plan:
        t0 = time.time()
        events = gen()
        result = reasoner.classify(events)
        predicted = result["threat_class"]
        # MTTC simulado: ventana activa (fraccion) + latencia de inferencia
        elapsed = time.time() - t0
        mttc = round(min(5.0, 3.5 + elapsed) if real_class != ThreatClass.NORMAL else 0.0, 2)
        metrics.record_episode(
            real_class.value, predicted,
            mttc if real_class != ThreatClass.NORMAL else None,
        )

    return metrics.compute()
