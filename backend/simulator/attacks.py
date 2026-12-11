"""Generadores de ataque en un entorno controlado (100% local).

Sustituyen a Hydra / hping3 / script de ransomware del paper, generando los
mismos EVENTOS que esas herramientas producirian, dentro del propio proceso.
Asi puedes probar los tres escenarios desde el frontend sin VMs ni riesgo.
"""
from __future__ import annotations

import os
import random
import threading
import time

from backend.core.config import HONEYPOT_DIR
from backend.core.models import EventType, SecurityEvent

ATTACKER_IP = "192.168.10.10"
LEGIT_IP = "192.168.10.20"


class AttackSimulator:
    def __init__(self, emit):
        """emit: callable(SecurityEvent) para inyectar eventos en la ingesta."""
        self.emit = emit
        self._threads: list[threading.Thread] = []

    def _run(self, fn):
        t = threading.Thread(target=fn, daemon=True)
        t.start()
        self._threads.append(t)

    # ---- Escenario 1: Fuerza Bruta SSH -----------------------------------
    def brute_force(self, intensity: int = 150, duration: float = 6.0, src_ip: str | None = None):
        attacker = src_ip or ATTACKER_IP
        def job():
            n = max(1, int(intensity))
            interval = duration / n
            for i in range(n):
                self.emit(SecurityEvent(
                    src_ip=attacker, dst_ip="10.0.10.10",
                    src_port=random.randint(40000, 60000), dst_port=22,
                    protocol="TCP", event_type=EventType.SSH_LOGIN_FAIL,
                    signature="SSH-BRUTE intento de login fallido",
                    detail=f"usuario=admin pass_try=#{i}",
                ))
                time.sleep(interval)
        self._run(job)

    # ---- Escenario 2: DoS (SYN / ICMP flood) -----------------------------
    def dos(self, intensity: int = 300, duration: float = 6.0, src_ip: str | None = None):
        attacker = src_ip or ATTACKER_IP
        def job():
            n = max(1, int(intensity))
            interval = duration / n
            for i in range(n):
                is_syn = random.random() < 0.6
                self.emit(SecurityEvent(
                    src_ip=attacker, dst_ip="10.0.10.10",
                    src_port=random.randint(1024, 65535),
                    dst_port=80 if is_syn else 0,
                    protocol="TCP" if is_syn else "ICMP",
                    event_type=EventType.TCP_SYN if is_syn else EventType.ICMP,
                    signature="DOS rafaga volumetrica SYN/ICMP",
                    detail=f"flood paquete #{i}",
                ))
                time.sleep(interval)
        self._run(job)

    # ---- Escenario 3: Ransomware (simulacion controlada) -----------------
    def ransomware(self, files: int = 30):
        """Cifra (renombra + reescribe) archivos senuelo del honeypot.

        El honeypot detecta las modificaciones y emite eventos de integridad.
        Es reversible: solo toca la carpeta data/honeypot.
        """
        def job():
            HONEYPOT_DIR.mkdir(parents=True, exist_ok=True)
            decoys = sorted(
                f for f in os.listdir(HONEYPOT_DIR)
                if f.startswith("documento_") and f.endswith(".txt")
            )
            # Si no quedan senuelos sin cifrar (p. ej. un ataque anterior ya
            # los convirtio todos en .locked), los recreamos para que el
            # ataque SIEMPRE tenga archivos que cifrar. Sin esto, un segundo
            # ataque no modificaria nada y el honeypot no emitiria eventos.
            if len(decoys) < files:
                existing = [f for f in os.listdir(HONEYPOT_DIR) if f.startswith("documento_") and f.endswith(".txt")]
                start = len(existing)
                for i in range(start, max(files, 30)):
                    fp = HONEYPOT_DIR / f"documento_{i:03d}.txt"
                    if not fp.exists():
                        try:
                            fp.write_text(f"Archivo senuelo {i} - contenido legitimo de la victima.\n")
                        except OSError:
                            pass
                decoys = sorted(
                    f for f in os.listdir(HONEYPOT_DIR)
                    if f.startswith("documento_") and f.endswith(".txt")
                )
            for name in decoys[:files]:
                src = HONEYPOT_DIR / name
                dst = HONEYPOT_DIR / (name + ".locked")
                try:
                    src.write_bytes(os.urandom(256))  # "cifrado"
                    os.replace(src, dst)
                except OSError:
                    pass
                time.sleep(0.01)  # rafaga de cifrado masivo (~100 mods/s)
        self._run(job)

    def restore_honeypot(self):
        """Revierte el 'cifrado': borra .locked y recrea los senuelos."""
        def job():
            if HONEYPOT_DIR.exists():
                for name in list(os.listdir(HONEYPOT_DIR)):
                    if name.endswith(".locked"):
                        try:
                            os.remove(HONEYPOT_DIR / name)
                        except OSError:
                            pass
        self._run(job)

    # ---- Trafico benigno de fondo ----------------------------------------
    def benign(self, requests: int = 8, duration: float = 5.0):
        def job():
            n = max(1, int(requests))
            interval = duration / n
            for i in range(n):
                self.emit(SecurityEvent(
                    src_ip=LEGIT_IP, dst_ip="10.0.10.10",
                    src_port=random.randint(40000, 60000), dst_port=80,
                    protocol="TCP", event_type=EventType.HTTP_REQUEST,
                    signature="", detail=f"GET /index.html cliente legitimo #{i}",
                ))
                time.sleep(interval)
        self._run(job)
