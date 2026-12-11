"""Motor Cognitivo: ReAct + Validacion Dual (Twin Minds).

Dos "mentes" separadas:
  1. Mente de diagnostico (reasoner): clasifica el vector de ataque y severidad.
     Usa Gemini si esta disponible; si no, un clasificador local determinista.
  2. Mente de politicas (policy guard): verifica que la accion propuesta sea
     segura (whitelist, no autodenegacion de servicio) ANTES de aprobarla.

Esta separacion evita que un error de clasificacion derive en un bloqueo
erroneo de infraestructura critica o de un cliente legitimo.
"""
from __future__ import annotations

from collections import Counter

from backend.agent.llm import GeminiEngine
from backend.core.config import settings
from backend.core.models import (
    ActionType,
    EventType,
    SecurityEvent,
    Severity,
    ThreatClass,
)

# Umbrales de la mente local (derivados del paper)
BRUTE_FORCE_FAILS = 10      # fallos SSH por ventana de 5s (~120/min)
DOS_PACKETS = 40            # paquetes SYN/ICMP por ventana
RANSOMWARE_MODS = 12        # modificaciones de archivo por ventana (patron de cifrado)


class Reasoner:
    """Mente de diagnostico. Prefiere Gemini, cae a heuristica local."""

    def __init__(self):
        self.gemini = GeminiEngine()

    def summarize(self, events: list[SecurityEvent]) -> dict:
        by_type = Counter(e.event_type.value for e in events)
        by_src = Counter(e.src_ip for e in events)
        top_src = by_src.most_common(1)[0][0] if by_src else ""
        return {
            "total_eventos": len(events),
            "por_tipo": dict(by_type),
            "ip_origen_dominante": top_src,
            "eventos_ip_dominante": by_src.get(top_src, 0),
            "firmas": list({e.signature for e in events if e.signature})[:10],
        }

    def classify(self, events: list[SecurityEvent]) -> dict:
        summary = self.summarize(events)

        # 0) Prioridad por VOLUMEN: un flood o un cifrado masivo es un hecho de
        #    datos, no una opinion. Si el volumen supera el umbral, clasificamos
        #    localmente y NO dejamos que Gemini lo rebaje a 'Normal'. Esto evita
        #    que un ataque real (p. ej. ping/SYN flood) pase desapercibido.
        from backend.core.models import EventType as _ET
        from collections import Counter as _C
        _bt = _C(e.event_type.value for e in events)
        _syn = _bt.get(_ET.TCP_SYN.value, 0)
        _icmp = _bt.get(_ET.ICMP.value, 0)
        _mods = _bt.get(_ET.FILE_MODIFIED.value, 0)
        _fails = _bt.get(_ET.SSH_LOGIN_FAIL.value, 0)
        if (_mods >= settings.ransomware_mods
                or (_syn + _icmp) >= settings.dos_packets
                or _fails >= settings.brute_force_fails):
            local = self._local_classify(events, summary)
            local["engine"] = "local"
            return local

        # 1) Intento con Gemini
        if self.gemini.available:
            result = self.gemini.classify(summary)
            if result and result.get("threat_class"):
                result["engine"] = "gemini"
                # La IP a mitigar es un HECHO de los eventos, no una opinion del
                # LLM: Gemini a veces devuelve la IP de la victima (10.0.10.10) o
                # una vacia, lo que impedia el bloqueo real. Forzamos la IP de
                # origen dominante observada en la ventana. Solo se respeta la de
                # Gemini si coincide con una IP real presente en los eventos.
                dominante = summary.get("ip_origen_dominante", "")
                ips_reales = {e.src_ip for e in events}
                gem_ip = (result.get("src_ip") or "").strip()
                if gem_ip not in ips_reales or gem_ip in ("", "0.0.0.0", "10.0.10.10"):
                    result["src_ip"] = dominante
                return self._normalize(result, summary)

        # 2) Clasificador local determinista
        local = self._local_classify(events, summary)
        local["engine"] = "local"
        return local

    def _local_classify(self, events: list[SecurityEvent], summary: dict) -> dict:
        by_type = Counter(e.event_type.value for e in events)
        by_src = Counter(e.src_ip for e in events)
        top_src = by_src.most_common(1)[0][0] if by_src else ""

        fails = by_type.get(EventType.SSH_LOGIN_FAIL.value, 0)
        syn = by_type.get(EventType.TCP_SYN.value, 0)
        icmp = by_type.get(EventType.ICMP.value, 0)
        mods = by_type.get(EventType.FILE_MODIFIED.value, 0)

        reasoning_steps = [f"Observacion: {dict(by_type)} de IP dominante {top_src}."]

        if mods >= settings.ransomware_mods:
            reasoning_steps.append(
                f"Pensamiento: {mods} modificaciones de archivo en el honeypot superan el umbral "
                f"({settings.ransomware_mods}); patron de cifrado masivo."
            )
            return {
                "threat_class": ThreatClass.RANSOMWARE.value,
                "severity": Severity.CRITICA.value,
                "confidence": min(1.0, 0.6 + mods / 100),
                # IP de origen dominante de los eventos de integridad: sera la
                # del atacante atribuido (o 10.0.10.10 si no hubo atribucion).
                "src_ip": top_src or "10.0.10.10",
                "reasoning": " ".join(reasoning_steps + ["Accion: aislar la subred de la victima."]),
            }

        if (syn + icmp) >= settings.dos_packets:
            reasoning_steps.append(
                f"Pensamiento: rafaga volumetrica de {syn} SYN + {icmp} ICMP supera el umbral "
                f"({settings.dos_packets}); saturacion del enlace."
            )
            return {
                "threat_class": ThreatClass.DOS.value,
                "severity": Severity.ALTA.value,
                "confidence": min(1.0, 0.6 + (syn + icmp) / 200),
                "src_ip": top_src,
                "reasoning": " ".join(reasoning_steps + ["Accion: aplicar rate-limiting en WAN."]),
            }

        if fails >= settings.brute_force_fails:
            reasoning_steps.append(
                f"Pensamiento: {fails} fallos de autenticacion SSH desde {top_src} superan el umbral "
                f"({settings.brute_force_fails}); ataque de diccionario."
            )
            return {
                "threat_class": ThreatClass.BRUTE_FORCE.value,
                "severity": Severity.MEDIA.value,
                "confidence": min(1.0, 0.6 + fails / 50),
                "src_ip": top_src,
                "reasoning": " ".join(reasoning_steps + ["Accion: regla DROP temporal para la IP."]),
            }

        reasoning_steps.append("Pensamiento: volumen dentro de rangos normales. Sin accion.")
        return {
            "threat_class": ThreatClass.NORMAL.value,
            "severity": Severity.NONE.value,
            "confidence": 0.8,
            "src_ip": top_src,
            "reasoning": " ".join(reasoning_steps),
        }

    def _normalize(self, result: dict, summary: dict) -> dict:
        valid_classes = {c.value for c in ThreatClass}
        valid_sev = {s.value for s in Severity}
        if result.get("threat_class") not in valid_classes:
            result["threat_class"] = ThreatClass.NORMAL.value
        if result.get("severity") not in valid_sev:
            result["severity"] = Severity.NONE.value
        try:
            result["confidence"] = float(result.get("confidence", 0.5))
        except (TypeError, ValueError):
            result["confidence"] = 0.5
        result.setdefault("reasoning", "")
        return result


class PolicyGuard:
    """Mente de politicas. Decide la accion y valida que sea segura."""

    def __init__(self, whitelist: list[str] | None = None):
        self.whitelist = set(whitelist or settings.whitelist)
        # TTL por tipo de amenaza, leido de la configuracion (.env). Permite
        # gestionar el tiempo de bloqueo/mitigacion sin tocar el codigo.
        self.ACTION_FOR_CLASS = {
            ThreatClass.BRUTE_FORCE: (ActionType.BLOCK_IP, settings.ttl_brute_force),
            ThreatClass.DOS: (ActionType.RATE_LIMIT, settings.ttl_dos),
            ThreatClass.RANSOMWARE: (ActionType.ISOLATE, settings.ttl_ransomware),
            ThreatClass.NORMAL: (ActionType.NONE, 0),
        }

    def decide(self, threat: ThreatClass, src_ip: str) -> tuple[ActionType, int, bool, str]:
        """Devuelve (accion, ttl, aprobada, nota)."""
        action, ttl = self.ACTION_FOR_CLASS.get(threat, (ActionType.NONE, 0))

        if action == ActionType.NONE:
            return action, 0, True, "Trafico clasificado como normal; no se requiere accion."

        # Validacion dual: nunca actuar contra una IP de la whitelist.
        if src_ip in self.whitelist:
            return (
                ActionType.NONE,
                0,
                False,
                f"VETO de politica: {src_ip} esta en la whitelist interna. "
                "Se evita autodenegacion de servicio.",
            )

        if not src_ip or src_ip == "0.0.0.0":
            return (
                action,
                ttl,
                True,
                "IP de origen no concluyente; se aplica mitigacion a nivel de interfaz.",
            )

        return action, ttl, True, f"Politica aprobada: {action.value} sobre {src_ip} por {ttl}s."
