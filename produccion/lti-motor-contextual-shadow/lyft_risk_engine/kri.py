"""Indicadores del curso (1.2.5.3). Solo lecturas; métricas no sustentadas = null.

No estima MTTR, tasa de parcheo ni cumplimiento de SLA sin datos suficientes.
"""
from __future__ import annotations
from typing import Any
import hashlib
from datetime import timedelta
from .core import ValidationError, _canonical, _when


def summarize(evaluations: list[dict], assets: list[dict], discoveries: list[dict],
              *, as_of: str | None = None, patch_max_age_days: int = 30,
              inventory_complete: bool = False) -> dict:
    """Construye KRI con evaluaciones *ya producidas*, inventario y descubrimiento.

    Todos los registros deben pertenecer a un mismo tenant; la función no consulta AWS.
    Para activos críticos se usa `criticality` 5 del CSV, sujeta a escala aprobada.
    """
    for name, items in (("evaluations", evaluations),("assets", assets),("discoveries", discoveries)):
        if not isinstance(items, list) or any(not isinstance(x, dict) for x in items):
            raise ValidationError(f"{name} debe ser lista de objetos")
    tenants = {r.get('tenant_id') for dataset in (evaluations, assets, discoveries) for r in dataset}
    if None in tenants or len(tenants) > 1:
        raise ValidationError('KRI: los registros deben pertenecer a un solo tenant y declararlo')
    for row in evaluations:
        digest = row.get('evaluacion_sha256')
        if not isinstance(digest, str) or digest != hashlib.sha256(
            _canonical({k: v for k, v in row.items() if k != 'evaluacion_sha256'})
        ).hexdigest():
            raise ValidationError('KRI: evaluación con hash lógico inválido')
    at = _when(as_of, 'kri.as_of') if as_of is not None else None
    if type(inventory_complete) is not bool:
        raise ValidationError('KRI: inventory_complete debe ser booleano explícito')
    if not isinstance(patch_max_age_days, int) or not 1 <= patch_max_age_days <= 365:
        raise ValidationError('KRI: patch_max_age_days fuera de rango')
    # Elegir por instante (no por orden de llegada); mismo hallazgo identificable
    latest = {}
    for row in evaluations:
        key = (row.get('tenant_id'), row.get('component_id'), row.get('cve'))
        if any(not isinstance(x, str) or not x for x in key):
            raise ValidationError('KRI: evaluación sin tenant/componente/CVE')
        stamp = _when(row.get('evaluado_en'), 'kri.evaluado_en', required=True)
        if at is not None and stamp > at:
            raise ValidationError('KRI: evaluación posterior a la fecha de corte')
        if key not in latest or stamp > _when(latest[key].get('evaluado_en'), 'kri.evaluado_en', required=True):
            latest[key] = row
    assessments = list(latest.values())
    validated, provisional, to_verify = 0, 0, 0
    for row in assessments:
        risk = row.get('riesgo_residual')
        if row.get('estado_evaluacion') == 'verification_required':
            to_verify += 1
        if isinstance(risk, dict) and isinstance(risk.get('score'), int) and risk['score'] >= 6:
            if row.get('estado_evaluacion') == 'assessed' and row.get('estado_aplicabilidad') == 'confirmed':
                validated += 1
            else:
                provisional += 1
    unseen = sum(x.get('status') == 'sin_registrar' for x in discoveries)
    inventory = {x.get('code'): x for x in assets if isinstance(x.get('code'), str) and x.get('code')}
    critical_assets = {x['code'] for x in inventory.values() if x.get('criticality') == 5}
    risky_assets = {row.get('asset_code') for row in assessments
                    if row.get('estado_evaluacion') == 'assessed' and
                    isinstance(row.get('riesgo_residual'), dict) and
                    isinstance(row['riesgo_residual'].get('score'), int) and
                    row['riesgo_residual']['score'] >= 6 and row.get('asset_code') in critical_assets}
    # Para evitar porcentajes espurios, sólo reportar cumplimiento si TODOS
    # los activos tienen estatus de parche verificado expresamente.
    patch_known = bool(assets) and inventory_complete is True and at is not None and all(
        type(x.get('patch_compliant')) is bool and
        x.get('patch_verified') is True and
        isinstance(x.get('patch_evidence_ref'), str) and bool(x['patch_evidence_ref'].strip()) and
        (verified := _when(x.get('patch_verified_at'), 'kri.patch_verified_at')) is not None and
        verified <= at and at - verified <= timedelta(days=patch_max_age_days)
        for x in assets)
    pct_patched = round(100 * sum(x['patch_compliant'] for x in assets) / len(assets), 2) if patch_known else None
    return {
        'tenant_id': next(iter(tenants)) if tenants else None,
        'hallazgos_evaluados_unicos': len(assessments),
        'hallazgos_alto_riesgo_formales': validated,
        'hallazgos_alto_riesgo_provisionales': provisional,
        'hallazgos_pendientes_verificacion': to_verify,
        'activos_criticos_con_hallazgos_altos_confirmados': len(risky_assets),
        'activos_criticos_en_inventario': len(critical_assets),
        'recursos_descubiertos_no_registrados': unseen,
        'porcentaje_activos_con_parches_al_dia': pct_patched,
        'tiempo_parcheo_p95_dias': None,
        'advertencias': (["No se acreditó cumplimiento de parches para todos los activos"] if not patch_known else [])+
            ["No hay datos de fechas instalación/corrección para estimar p95"]
    }
