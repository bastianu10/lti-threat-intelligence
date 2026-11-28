"""Interpretación prudente del grafo de dependencias del esquema v3.

Una arista dependiente -> proveedor indica un potencial impacto indirecto;
NO confirma que una CVE particular se propague por esa arista.
"""
from __future__ import annotations
import json
from typing import Any
from lyft_risk_engine.core import ValidationError


def decode_json_array(value: Any, field: str) -> list:
    if value is None:
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError) as exc:
            raise ValidationError(f"{field}: JSON inválido") from exc
    if not isinstance(value, list):
        raise ValidationError(f"{field}: se esperaba arreglo")
    return value


def describe_dependents(value: Any) -> dict:
    if value is None:
        return {
            "estado": "no_verificado",
            "dependientes_directos": None,
            "numero_dependientes": None,
            "dependientes_criticos": None,
            "requiere_validacion_propagacion": True,
            "nota": "Relaciones no consultadas por falta de permisos. No afirmar que hay cero dependencias.",
        }
    data = decode_json_array(value, "dependientes_directos")
    clean = []
    for i, dep in enumerate(data):
        if not isinstance(dep, dict):
            raise ValidationError(f"dependientes_directos[{i}]: objeto requerido")
        crit = dep.get("criticidad")
        env = dep.get("ambiente")
        code = dep.get("activo_codigo")
        kind = dep.get("tipo_dependencia")
        if isinstance(crit, bool) or not isinstance(crit, int) or not 1 <= crit <= 5:
            raise ValidationError(f"dependientes_directos[{i}].criticidad inválida")
        if not isinstance(code, str) or not code.strip():
            raise ValidationError(f"dependientes_directos[{i}].activo_codigo inválido")
        if env not in ("produccion", "pruebas", "escenarios"):
            raise ValidationError(f"dependientes_directos[{i}].ambiente inválido")
        if kind not in ("ejecucion", "datos", "autenticacion", "red"):
            raise ValidationError(f"dependientes_directos[{i}].tipo_dependencia inválido")
        clean.append({"activo_codigo": code, "criticidad": crit, "ambiente": env,
                      "tipo_dependencia": kind})
    return {
        "estado": "consultado",
        "dependientes_directos": sorted(clean, key=lambda v: (v["activo_codigo"], v["tipo_dependencia"])),
        "numero_dependientes": len(clean),
        "dependientes_criticos": sum(dep["criticidad"] == 5 for dep in clean),
        "requiere_validacion_propagacion": bool(clean),
        "nota": "Aristas invertidas desde la infraestructura dependiente hacia el activo analizado; impacto indirecto no confirmado.",
    }
