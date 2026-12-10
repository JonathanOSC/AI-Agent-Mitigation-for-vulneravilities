"""Metricas de evaluacion del agente (fase Evaluacion del paper).

Calcula matriz de confusion, exactitud, precision, sensibilidad, F1-score
macro y el Tiempo Medio de Contencion (MTTC) a partir de episodios
etiquetados (clase real vs clase predicha).
"""
from __future__ import annotations

import threading

from backend.core.models import ThreatClass

CLASSES = [c.value for c in ThreatClass]


class MetricsTracker:
    def __init__(self):
        self._lock = threading.Lock()
        # matrix[real][predicha]
        self.matrix: dict[str, dict[str, int]] = {
            r: {c: 0 for c in CLASSES} for r in CLASSES
        }
        self.mttc_by_class: dict[str, list[float]] = {c: [] for c in CLASSES}

    def record_episode(self, real: str, predicted: str, mttc: float | None = None):
        with self._lock:
            if real in self.matrix and predicted in self.matrix[real]:
                self.matrix[real][predicted] += 1
            if mttc is not None and real in self.mttc_by_class:
                self.mttc_by_class[real].append(mttc)

    def reset(self):
        with self._lock:
            self.matrix = {r: {c: 0 for c in CLASSES} for r in CLASSES}
            self.mttc_by_class = {c: [] for c in CLASSES}

    def compute(self) -> dict:
        with self._lock:
            matrix = {r: dict(cols) for r, cols in self.matrix.items()}
            mttc = {k: list(v) for k, v in self.mttc_by_class.items()}

        total = sum(matrix[r][c] for r in CLASSES for c in CLASSES)
        correct = sum(matrix[c][c] for c in CLASSES)
        accuracy = (correct / total) if total else 0.0

        per_class = {}
        f1s = []
        for c in CLASSES:
            tp = matrix[c][c]
            fp = sum(matrix[r][c] for r in CLASSES if r != c)
            fn = sum(matrix[c][p] for p in CLASSES if p != c)
            precision = tp / (tp + fp) if (tp + fp) else 0.0
            recall = tp / (tp + fn) if (tp + fn) else 0.0
            f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
            per_class[c] = {
                "precision": round(precision, 4),
                "sensibilidad": round(recall, 4),
                "f1": round(f1, 4),
                "soporte": tp + fn,
            }
            # Promedia F1 solo de clases con soporte (evita sesgar el macro)
            if (tp + fn) > 0:
                f1s.append(f1)

        f1_macro = (sum(f1s) / len(f1s)) if f1s else 0.0

        all_mttc = [v for lst in mttc.values() for v in lst]
        mttc_avg = (sum(all_mttc) / len(all_mttc)) if all_mttc else 0.0
        mttc_per_class = {
            c: round(sum(v) / len(v), 2) if v else 0.0 for c, v in mttc.items()
        }

        return {
            "matriz_confusion": matrix,
            "clases": CLASSES,
            "exactitud": round(accuracy, 4),
            "f1_macro": round(f1_macro, 4),
            "por_clase": per_class,
            "mttc_promedio": round(mttc_avg, 2),
            "mttc_por_clase": mttc_per_class,
            "total_episodios": total,
        }
