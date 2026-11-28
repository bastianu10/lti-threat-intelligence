"""Comparison of two immutable assessments; intended for dashboard 'antes/después'."""
from __future__ import annotations
from typing import Any
import hashlib
from .core import ValidationError, _canonical, _when

FIELDS = ("estado_aplicabilidad", "estado_evaluacion", "severidad_tecnica",
          "riesgo_inherente", "riesgo_residual", "prioridad_operativa",
          "prioridad_tipo", "controles_descontados", "advertencias",
          "fuente", "motor", "politica_sha256", "metodologia", "probabilidad_tamizaje",
          "probabilidad_anual_aprobada", "riesgo_propietario", "tolerancia_aprobada", "supera_tolerancia", "escenario", "requiere_plan_tratamiento")


def compare(previous: dict, current: dict) -> dict:
    if not isinstance(previous, dict) or not isinstance(current, dict):
        raise ValidationError("Se requieren dos evaluaciones JSON")
    key_names = ("tenant_id", "component_id", "cve")
    for name in key_names:
        if not previous.get(name) or previous.get(name) != current.get(name):
            raise ValidationError(f"Comparación prohibida: {name} diferente o ausente")
    for label, row in (("antes", previous), ("después", current)):
        digest = row.get("evaluacion_sha256")
        if not isinstance(digest, str) or digest != hashlib.sha256(
            _canonical({k: v for k, v in row.items() if k != "evaluacion_sha256"})
        ).hexdigest():
            raise ValidationError(f"Evaluación {label} con hash lógico inválido o ausente")
    if previous.get("evaluacion_sha256") == current.get("evaluacion_sha256"):
        return {"tenant_id": current["tenant_id"], "component_id": current["component_id"],
                "cve": current["cve"], "cambios": {}, "cambio_detectado": False,
                "antes_hash": previous.get("evaluacion_sha256"),
                "despues_hash": current.get("evaluacion_sha256")}
    old_at = _when(previous.get('evaluado_en'), 'antes.evaluado_en', required=True)
    new_at = _when(current.get('evaluado_en'), 'despues.evaluado_en', required=True)
    if new_at <= old_at:
        raise ValidationError('El antes/después requiere evaluación posterior con fecha estrictamente mayor; para contrafactuales use comparaciones de escenarios, no historial')
    deltas = {name: {"antes": previous.get(name), "despues": current.get(name)}
              for name in FIELDS if previous.get(name) != current.get(name)}
    return {
        "tenant_id": current["tenant_id"], "component_id": current["component_id"],
        "cve": current["cve"], "cambio_detectado": bool(deltas),
        "cambios": deltas,
        "antes_hash": previous.get("evaluacion_sha256"),
        "despues_hash": current.get("evaluacion_sha256"),
        "observacion": "Este diff identifica cambios de valores, no prueba causalidad ni autoriza remediaciones.",
    }
