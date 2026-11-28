"""Contexto determinista v1.3.3 para el adaptador Bedrock v2.

No calcula prioridades, no invoca modelos, no concede aprobaciones. Cada valor
sale de la MISMA fila RDS de la evaluación; lo no consultado permanece NULL.
"""
from __future__ import annotations

import hashlib
import json
import math
from datetime import date, datetime, timezone, timedelta
from decimal import Decimal
from typing import Any


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, str):
        return value
    raise ValueError("Fecha incompatible en contexto de agente")


def _date(value: Any) -> str | None:
    iso = _iso(value)
    return iso[:10] if iso else None


def _number(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        raise ValueError("Tipo numérico inesperado en contexto de agente")
    out = float(value)
    if not math.isfinite(out):
        raise ValueError("Valor no finito en contexto de agente")
    return out


def _dt(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        val = value
    elif isinstance(value, date):
        val = datetime.combine(value, datetime.min.time(), tzinfo=timezone.utc)
    elif isinstance(value, str):
        val = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        raise ValueError("Fecha inválida en evidencias")
    if val.tzinfo is None or val.utcoffset() is None:
        raise ValueError("Fecha sin zona horaria en evidencias")
    return val.astimezone(timezone.utc)


def build_context(row: dict, *, assessed_at: str, dependencies_read: bool,
                  history_read: bool) -> tuple[dict, dict, dict]:
    """Devuelve contexto_agente, cruce y metadatos de evidencia; sin inventar datos."""
    date_eval = _dt(assessed_at)
    rec_date = _dt(row.get("recertificado_en")) if history_read else None
    rec_state = row.get("recertificacion_resultado") if history_read else None
    if rec_state is not None and rec_state not in ("sin_cambios", "con_cambios"):
        raise ValueError("recertificacion_resultado: CHECK no reconocido")
    rec_days = (date_eval - rec_date).total_seconds() / 86400 if rec_date else None
    # Sin una atestación explícita de conciliación CMDB, ni siquiera
    # 'sin_cambios' demuestra estado de inventario 'verificado'.
    inventory_state = ("desconocido" if rec_date is None else
                       "no_vigente" if rec_days < 0 or rec_days > 90 else
                       "vigente_sin_conciliar")
    inventory_quality = ("no_consultable" if not history_read else
                         "desconocido" if rec_date is None else
                         "declarado_sin_evidencia")

    exp = row.get("expuesto_internet")
    if exp is not None and not isinstance(exp, bool):
        raise ValueError("expuesto_internet: tipo inesperado")
    deps = row.get("dependientes_directos") if dependencies_read else None
    if deps is not None and not isinstance(deps, list):
        raise ValueError("dependientes_directos: lista o null esperado")
    cvss = row.get("cvss_metricas") or []
    if not isinstance(cvss, list):
        raise ValueError("cvss_metricas: lista requerida")
    cvss_serial = [dict(version=str(m["version"]), vector=m["vector"],
                        puntaje_base=_number(m["puntaje_base"]),
                        fuente=m.get("fuente", "unspecified")) for m in cvss]

    context = {
        "metodo_deteccion": row.get("metodo_deteccion"),
        "hallazgo_estado": row.get("hallazgo_estado"),
        "activo_tipo": row.get("activo_tipo"),
        "capa": row.get("capa"),
        "dominio_negocio": row.get("dominio_negocio"),
        "criticidad": row.get("criticidad"),
        "clasificacion_informacion": row.get("clasificacion_informacion"),
        "ambiente": row.get("ambiente"),
        "expuesto_internet": exp,
        "rto_minutes": row.get("rto_minutes"),
        "rpo_minutes": row.get("rpo_minutes"),
        "vendor": row.get("vendor"),
        "producto_nombre": row.get("producto_nombre"),
        "componente_version": row.get("componente_version"),
        "descripcion": "",  # No consultada: no inventar texto del feed.
        "cwe": [],          # Sin lectura CWE: NO afirmar ausencia; ver fuentes_no_lectura.
        "en_kev": row.get("en_kev"),
        "kev_fecha_limite": _date(row.get("kev_fecha_limite")),
        "uso_ransomware": row.get("uso_ransomware"),
        "epss": _number(row.get("epss")),
        "epss_percentil": _number(row.get("epss_percentil")),
        "epss_fecha": _date(row.get("epss_fecha")),
        "cvss_metricas": cvss_serial,
        "dependientes_directos": deps,
        "recertificado_en": _iso(rec_date),
        "recertificacion_resultado": rec_state,
        "inventario_estado_estimado": inventory_state,
        "inventario_estado_verificacion": inventory_quality,
        "versiones_afectadas": None,  # Fuente técnica no conectada.
        "version_corregida": None,
        "kev_comprobado_en": None,  # No hay fecha de consulta autenticada.
        "cvss_comprobado_en": None,
        "exposicion_estado_verificacion": ("desconocido" if exp is None else
                                            "declarado_sin_evidencia"),
        "dependencias_estado_verificacion": ("verificado" if deps is not None else
                                               "no_consultable" if not dependencies_read else
                                               "desconocido"),
    }

    priority = row.get("prioridad_final") if history_read else None
    prev_date = _iso(row.get("cruce_evaluado_en")) if history_read else None
    has_cross = priority is not None
    cruce = {
        "prioridad_final": int(priority) if has_cross else None,
        "prioridad_base": (int(row["prioridad_base"]) if has_cross and row.get("prioridad_base") is not None else None),
        "prioridad_piso": (int(row["prioridad_piso"]) if has_cross and row.get("prioridad_piso") is not None else None),
        "puntaje_riesgo": _number(row.get("puntaje_riesgo")) if has_cross else None,
        "evaluado_en": prev_date,
        "corrida_id": row.get("cruce_corrida_id") if has_cross else None,
        "misma_corrida": (row.get("cruce_misma_corrida") is True) if has_cross else None,
        "disponible": has_cross,
        "origen": "cruce" if has_cross else None,
    }
    if not has_cross:
        cruce["motivo"] = ("consulta_historica_deshabilitada" if not history_read else
                           "sin_evaluacion_anterior_visible")
    elif not cruce["misma_corrida"]:
        cruce["motivo"] = "comparacion_de_corrida_anterior"
    else:
        cruce["motivo"] = None

    audit = {
        "exposicion": False,  # No atestación independiente por solo leer el campo booleano.
        "recertificacion": bool(rec_date),
        "recertificacion_vigente_90d": bool(rec_days is not None and 0 <= rec_days <= 90),
        "recertificacion_vigente_30d": bool(rec_days is not None and 0 <= rec_days <= 30),
        "inventario_conciliado": False,  # No existe prueba de conciliación en esas tablas.
        "cruce_misma_corrida": cruce["misma_corrida"],
    }
    return context, cruce, audit


def evaluation_context_digest(result: dict, context: dict, cruce: dict,
                              evidence: dict) -> str:
    """SHA de resultado + contexto + cruce + evidencias (SIN autorreferencia).

    No sustituye el hash original del core: éste permanece almacenado por separado.
    No es una firma ni autentica el origen del contexto por sí solo.
    """
    tmp = dict(result)
    tmp.pop("evaluacion_sha256", None)
    raw = json.dumps({"resultado": tmp, "contexto_agente": context,
                      "cruce": cruce, "evidencia_autenticada": evidence},
                     sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                     allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
