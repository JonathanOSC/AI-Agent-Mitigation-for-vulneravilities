"""Cliente opcional de Gemini para el razonamiento ReAct.

Si no hay GEMINI_API_KEY, este modulo queda inactivo y el motor cognitivo
usa su clasificador local determinista. Nunca se registra la clave.
"""
from __future__ import annotations

import json

from backend.core.config import settings

_SYSTEM = """Eres el nucleo cognitivo de un agente autonomo de respuesta a
incidentes de ciberseguridad. Operas bajo el paradigma ReAct: razonas sobre la
secuencia de eventos de una ventana de telemetria y decides una clasificacion.

Clases posibles: "Normal", "Fuerza Bruta", "DoS", "Ransomware".
Severidad: "Ninguna", "Media", "Alta", "Critica".

Responde SIEMPRE y UNICAMENTE con un objeto JSON valido con estas claves:
{
  "threat_class": "<una de las clases>",
  "severity": "<una severidad>",
  "confidence": <0.0 a 1.0>,
  "src_ip": "<ip de origen principal o vacio>",
  "reasoning": "<explicacion breve del razonamiento>"
}
No agregues texto fuera del JSON."""


class GeminiEngine:
    def __init__(self):
        self.available = False
        self.model = None
        if not settings.llm_enabled:
            return
        try:
            import google.generativeai as genai

            genai.configure(api_key=settings.gemini_api_key)
            self.model = genai.GenerativeModel(
                settings.gemini_model, system_instruction=_SYSTEM
            )
            self.available = True
        except Exception:
            self.available = False

    def classify(self, summary: dict) -> dict | None:
        """Devuelve el dict de clasificacion de Gemini, o None si falla."""
        if not self.available:
            return None
        prompt = (
            "Analiza esta ventana de eventos de seguridad y clasifica el incidente.\n\n"
            + json.dumps(summary, ensure_ascii=False, indent=2)
        )
        try:
            resp = self.model.generate_content(prompt)
            text = (resp.text or "").strip()
            # limpia posibles fences ```json
            if text.startswith("```"):
                text = text.strip("`")
                if text.lower().startswith("json"):
                    text = text[4:]
            return json.loads(text)
        except Exception:
            return None
