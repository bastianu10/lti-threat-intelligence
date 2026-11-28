"""ÚNICA ruta de cálculo: RDS v3 -> bridge v1.2 -> core.evaluate.

Las dependencias se tratan como contexto de revisión hasta que exista evidencia
validada de una propagación real. No se recalcula la fórmula en Lambda.
"""
from __future__ import annotations
from datetime import datetime
from .graph_context import decode_json_array, describe_dependents
from .bedrock_contract import build_payload
from .agent_context_v2 import evaluation_context_digest
from .context_v21 import build_v21_context
from .contract_v21 import motor_priority_with_cross
from lyft_risk_engine.rds_v3_bridge import evaluate_v3_export


def normalize_row(row: dict) -> dict:
    """pg8000 puede devolver JSONB como str; preservar el resto de tipos SQL."""
    clean = dict(row)
    clean["cvss_metricas"] = decode_json_array(clean.get("cvss_metricas"), "cvss_metricas")
    if clean.get("dependientes_directos") is None:
        clean["dependientes_directos"] = None  # acceso no disponible ≠ 0 dependientes
    else:
        clean["dependientes_directos"] = decode_json_array(clean["dependientes_directos"], "dependientes_directos")
    for k in ("tenant_id", "componente_id", "hallazgo_id"):
        if k in clean and clean[k] is not None:
            clean[k] = str(clean[k])
    return clean


def evaluate_row(row: dict, *, tenant_id: str, assessed_at: str,
                 trusted_context: dict | None = None,
                 dependencies_read: bool = False,
                 history_read: bool = False) -> dict:
    """trusted_context SOLO puede venir de un backend que autentique evidencias.

    El handler Lambda NO acepta evidencias arbitrarias del evento o del LLM.
    """
    clean = normalize_row(row)
    # Defensa en profundidad: un lote sin lectura autorizada de grafo NO puede
    # infiltrar una lista de relaciones desde una fila ajena a esa consulta.
    if not dependencies_read:
        clean["dependientes_directos"] = None
    compared = evaluate_v3_export(clean, authorized_tenant=tenant_id,
                                  assessed_at=assessed_at, verified_context=trusted_context)
    # Fórmula de riesgo únicamente en core.py; nunca hacer P×I aquí.
    original_core = dict(compared["resultado"])
    dependents = describe_dependents(clean["dependientes_directos"])
    context, cruce, evidence, absence = build_v21_context(
        clean, assessed_at=assessed_at, dependencies_read=dependencies_read,
        history_read=history_read)
    result = motor_priority_with_cross(original_core, cruce,
                                       en_kev=clean.get("en_kev"),
                                       expuesto_internet=clean.get("expuesto_internet"))
    if evidence.get('epss_fecha_posterior_a_evaluacion'):
        result['advertencias'] = sorted(set(result.get('advertencias', [])) | {'EPSS_FECHA_POSTERIOR_A_EVALUACION'})
    original_sha = original_core["evaluacion_sha256"]
    # El digest se calcula al final y cubre también el contexto que leerá Bedrock.
    result["evaluacion_sha256"] = evaluation_context_digest(result, context, cruce, evidence)
    compared['comparacion_legacy']['prioridad_nueva'] = result['prioridad_operativa']
    # Contrato legacy de diagnóstico conserva los objetos de riesgo completos.
    # La integración Bedrock v2.1 consume resultado/contexto/cruce, no este payload.
    agent = build_payload(original_core, dependencies=dependents)
    if agent is not None:
        agent['prioridad'] = result['prioridad_operativa']
        agent['evaluacion_sha256'] = result['evaluacion_sha256']
    # El SHA ampliado cubre resultado, contexto, cruce y evidencia; el SHA original
    # del core queda como motor_core_evaluacion_sha256 para auditoría.
    return {
        "resultado": result,
        "comparacion_legacy": compared["comparacion_legacy"],
        "dependencias": dependents,
        "contexto_agente": context,
        "cruce": cruce,
        "evidencia_autenticada": evidence,
        "motor_core_evaluacion_sha256": original_sha,
        "motor_core_resultado": original_core,
        "cruce_motivo_ausencia": absence,
        "envio_agente": agent,
        "no_persistir_en_evaluaciones_v3": True,
    }
