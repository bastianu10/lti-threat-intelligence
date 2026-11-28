"""Selección y contrato mínimo hacia un SOLO agente Bedrock, sin invocación.

El agente puede explicar, solicitar evidencia y proponer tratamiento; no aprobar
ni mutar puntajes ni aceptar un riesgo. Los casos ambiguos son verificación,
no vulnerabilidades confirmadas.
"""
from __future__ import annotations
import json


def route(result: dict) -> str:
    status = result.get("estado_evaluacion")
    if status in ("excluded", "planned_asset"):
        return "none"
    if status == "verification_required":
        return "verify"
    if result.get("prioridad_operativa") in ("P1", "P2"):
        return "treatment"
    if result.get("requiere_revision_humana") and any(
        c in result.get("advertencias", [])
        for c in ("INVENTARIO_DISCREPANTE", "APLICABILIDAD_SIN_EVIDENCIA", "CVSS_FUENTES_DIFIEREN")
    ):
        return "verify"
    return "none"


def build_payload(result: dict, *, dependencies: dict | None = None, max_bytes: int = 20480) -> dict | None:
    action = route(result)
    if action == "none":
        return None
    selected = result.get("severidad_tecnica") or {}
    ctx = {
        "schema_version": "bedrock-triage-v1.3",
        "accion_permitida": "investigar_evidencia" if action == "verify" else "proponer_tratamiento",
        "case_id": result.get("case_id"), "tenant_id": result.get("tenant_id"),
        "cve": result.get("cve"), "component_id": result.get("component_id"),
        "asset_code": result.get("asset_code"),
        "estado_aplicabilidad": result.get("estado_aplicabilidad"),
        "estado_evaluacion": result.get("estado_evaluacion"),
        "prioridad_tipo": result.get("prioridad_tipo"),
        "prioridad": result.get("prioridad_operativa"),
        "riesgo_inherente": result.get("riesgo_inherente"),
        "riesgo_residual": result.get("riesgo_residual"),
        "severidad_tecnica": {k: selected.get(k) for k in ("version", "score", "vector", "source")},
        "advertencias": result.get("advertencias", []),
        "reglas": [{"codigo": v.get("regla"), "explicacion": v.get("explicacion"),
                     "evidencias": v.get("evidencias", [])} for v in result.get("razones", [])],
        "evidencia_hash": result.get("entrada_sha256"),
        "politica_sha256": result.get("politica_sha256"),
        "evaluacion_sha256": result.get("evaluacion_sha256"),
        "motor": result.get("motor"),
        "dependencias": dependencies or {"numero_dependientes": 0, "requiere_validacion_propagacion": False},
        "restricciones": {
            "no_cambiar_prioridad": True,
            "no_inventar_aplicabilidad": True,
            "no_aceptar_riesgo": True,
            "no_ejecutar_remediacion": True,
            "salida_requiere_validacion": True,
        },
    }
    if len(json.dumps(ctx, ensure_ascii=False, default=str).encode("utf-8")) > max_bytes:
        # En caso de límite, fallar explícitamente; no recortar evidencia silenciosamente.
        raise ValueError("Payload Bedrock supera el límite por caso; usar referencia a S3")
    return ctx
