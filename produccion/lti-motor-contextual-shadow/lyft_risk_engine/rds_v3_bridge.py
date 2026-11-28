"""Adaptador puro y sin acceso a red para filas de PostgreSQL v3.

Entradas: un registro exportado con permisos de lectura, previamente filtrado por tenant.
Salida: contrato de risk_engine.evaluate() y una comparación de prioridades.
NO usa SQL, no escribe, no acepta confirmación por `cruce_exacto`.
"""
from __future__ import annotations

from datetime import date, datetime, timezone
from decimal import Decimal
import re
from typing import Any

from .core import ValidationError, evaluate, CONFIRM_METHODS


def _str(value: Any, key: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{key}: requerido como cadena no vacía")
    return value.strip()


def _iso(value: Any, name: str) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValidationError(f"{name}: debe incluir zona horaria")
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, str):
        return value
    raise ValidationError(f"{name}: fecha incompatible")


def _float(value: Any, key: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (str, int, float, Decimal)):
        raise ValidationError(f"{key}: número incompatible")
    try:
        x = float(value)
    except ValueError as e:
        raise ValidationError(f"{key}: número inválido") from e
    return x  # core.py valida rango y finitud


def build_case_from_v3(row: dict, *, authorized_tenant: str, assessed_at: str,
                       verified_context: dict | None = None) -> dict:
    """Construye una evaluación **candidata** salvo evidencia externa autenticada.

    `row` contiene columnas de v_hallazgos_tablero + cvss_metricas/corridas
    exportadas por el backend. `verified_context` NO debe proceder de un LLM.
    Las afirmaciones de verificación deberán autenticarse en el backend real.
    """
    if not isinstance(row, dict):
        raise ValidationError("row: se espera objeto")
    tenant = _str(row.get("tenant_id"), "row.tenant_id")
    if tenant != _str(authorized_tenant, "authorized_tenant"):
        raise ValidationError("tenant: no coincide con el contexto autorizado")
    verified_context = verified_context or {}
    if not isinstance(verified_context, dict):
        raise ValidationError("verified_context: objeto requerido")
    case_id = _str(row.get("hallazgo_id"), "hallazgo_id")
    component = _str(row.get("componente_id"), "componente_id")
    cve = _str(row.get("cve"), "cve").upper()
    _str(row.get("activo_codigo"), "activo_codigo")
    crit = row.get("criticidad")
    if isinstance(crit, bool) or not isinstance(crit, int) or not 1 <= crit <= 5:
        raise ValidationError("criticidad: entero de 1 a 5")
    environment = _str(row.get("ambiente"), "ambiente")
    if environment not in ("produccion", "pruebas", "escenarios"):
        raise ValidationError("ambiente: valor fuera del esquema SQL v3")
    if row.get("componente_retirado_en") or row.get("despliegue_dado_de_baja_en") or row.get("activo_dado_de_baja_en"):
        raise ValidationError("recurso retirado: no generar hallazgos operativos nuevos")
    exposure = row.get("expuesto_internet")
    if exposure is not None and not isinstance(exposure, bool):
        raise ValidationError("expuesto_internet: booleano o null")

    # Una marca de detección de `rds_cruce` no demuestra por sí sola
    # que se hayan cumplido todas las condiciones lógicas de NVD.
    applicability = {"state": "candidate", "method": "legacy_candidate", "evidence_refs": []}
    auth = verified_context.get("applicability")
    if isinstance(auth, dict) and verified_context.get("applicability_authenticated") is True:
        refs = auth.get("evidence_refs")
        if (auth.get("state") in ("confirmed", "not_applicable", "rejected")
            and auth.get("method") in CONFIRM_METHODS
            and isinstance(refs, list) and refs and all(isinstance(x, str) and x.strip() for x in refs)):
            applicability = {"state": auth["state"], "method": auth["method"], "evidence_refs": refs}

    metrics = row.get("cvss_metricas") or []
    if not isinstance(metrics, list):
        raise ValidationError("cvss_metricas: lista requerida")
    cvss = []
    for item in metrics:
        if not isinstance(item, dict):
            raise ValidationError("cvss_metricas: registro inválido")
        cvss.append({"version": str(item["version"]), "vector": item["vector"],
                     "score": _float(item["puntaje_base"], "puntaje_base"),
                     "source": item.get("fuente", "unspecified")})

    listed = row.get("en_kev")
    if listed is not None and not isinstance(listed, bool):
        raise ValidationError("en_kev: booleano o null")
    epss_value = row.get("epss")
    epss_date = row.get("epss_fecha")
    epss = None
    if epss_value is not None and epss_date is not None:
        epss = {"score": _float(epss_value, "epss"), "date": _iso(epss_date, "epss_fecha")}

    # SQL v3 no tiene `vulnStatus`; no convertir una descripción en estado oficial.
    status = "unknown"
    if verified_context.get("nvd_status_authenticated") is True:
        status = _str(verified_context.get("nvd_status"), "nvd_status")

    inv = verified_context.get("inventory", {})
    if not isinstance(inv, dict):
        raise ValidationError("inventory: objeto requerido")
    inv_verified = inv.get("reconciliation_authenticated") is True
    reconcil = inv.get("reconciled") if inv_verified else None
    inv_state = "reconciled" if reconcil is True else "discrepancy" if reconcil is False else "unknown"
    active_attestation = inv.get("operational_attested") is True and inv.get("attestation_authenticated") is True
    proposed_attestation = inv.get("proposed_attested") is True and inv.get("attestation_authenticated") is True
    deployment = "proposed" if proposed_attestation else "operational" if active_attestation else "unknown"
    asset = {"code": row["activo_codigo"], "criticality": crit, "environment": environment,
             "deployment_state": deployment, "inventory_state": inv_state,
             "verified_at": _iso(inv.get("recertificado_en"), "recertificado_en") if inv_verified else None,
             "exposed_internet": exposure,
             "information_classification": row.get("clasificacion_informacion")}
    if inv.get("exposure_authenticated") is True:
        asset["exposure_evidence_ref"] = inv.get("exposure_evidence_ref")
        asset["exposure_verified_at"] = _iso(inv.get("exposure_verified_at"), "exposure_verified_at")
    if inv.get("business_impacts_authenticated") is True:
        for key in ("business_impacts", "business_impacts_approved_by", "business_impacts_evidence_ref"):
            if key in inv:
                asset[key] = inv[key]
    for key in ("rto_minutes", "rpo_minutes"):
        if row.get(key) is not None:
            val = row[key]
            if isinstance(val, bool) or not isinstance(val, int):
                raise ValidationError(f"{key}: debe ser entero; transformar SQL INTERVAL en el exportador autorizado")
            asset[key] = val

    source = {}
    if row.get("s3_clave"):
        source["snapshot"] = _str(row["s3_clave"], "s3_clave")
    if row.get("s3_sha256"):
        sha = _str(row["s3_sha256"], "s3_sha256")
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValidationError("s3_sha256: hash inválido")
        source["manifest_sha256"] = sha
    if inv_verified and inv.get("cmdb_revision"):
        source["cmdb_revision"] = _str(inv["cmdb_revision"], "cmdb_revision")

    # No confiar en controles, escenarios o aprobaciones que lleguen desde el modelo
    # o directamente desde un campo de texto no autenticado.
    controls = verified_context.get("controls", []) if verified_context.get("controls_authenticated") is True else []
    scenario = verified_context.get("risk_scenario") if verified_context.get("scenario_authenticated") is True else None
    governance = verified_context.get("governance") if verified_context.get("governance_authenticated") is True else None
    case = {
        "case_id": case_id, "tenant_id": tenant, "component_id": component,
        "cve": cve, "assessed_at": _iso(assessed_at, "assessed_at"),
        "applicability": applicability,
        "asset": asset,
        "vulnerability": {
            "status": status, "cvss": cvss,
            "cvss_checked_at": _iso(row.get("cvss_comprobado_en"), "cvss_comprobado_en"),
            "kev": {"listed": listed, "checked_at": _iso(row.get("kev_comprobado_en"), "kev_comprobado_en")},
            "epss": epss,
        },
        "controls": controls, "source": source,
    }
    if scenario is not None:
        case["risk_scenario"] = scenario
    if governance is not None:
        case["governance"] = governance
    return case


def evaluate_v3_export(row: dict, *, authorized_tenant: str, assessed_at: str,
                       verified_context: dict | None = None) -> dict:
    """Evalúa un registro exportado. Nunca ejecuta SQL ni persiste resultados."""
    payload = build_case_from_v3(row, authorized_tenant=authorized_tenant,
                                 assessed_at=assessed_at, verified_context=verified_context)
    result = evaluate(payload)
    return {"resultado": result,
            "comparacion_legacy": {"prioridad_previa": row.get("prioridad_final"),
                                   "puntaje_previo_0_100": row.get("puntaje_riesgo"),
                                   "prioridad_nueva": result["prioridad_operativa"],
                                   "riesgo_residual_1_9": (result["riesgo_residual"] or {}).get("score"),
                                   "nota": "Escalas distintas: no convertir ni sobrescribir puntaje_riesgo 0-100."},
            "no_persistir_en_evaluaciones_v3": True}
