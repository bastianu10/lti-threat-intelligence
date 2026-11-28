"""Contrato v2.1 RC1: política compartida y prioridades autoritativas del motor.

La función core.evaluate sigue siendo la única fórmula de P/I/R. Este módulo
aplica el piso EXTERNO del cruce a la prioridad del core y publica procedencia.
No calcula riesgo ni acepta decisiones del modelo.
"""
from __future__ import annotations

import hashlib
import json
import copy
from pathlib import Path

_POLICY_PATH = Path(__file__).resolve().parent / 'contrato' / 'politica-verificacion-v1.json'


def load_verification_policy() -> tuple[dict, str]:
    policy = json.loads(_POLICY_PATH.read_text(encoding='utf-8'))
    digest = hashlib.sha256(json.dumps(policy, sort_keys=True, ensure_ascii=False,
                                      separators=(',', ':')).encode('utf-8')).hexdigest()
    if policy.get('schema_version') != 'politica-verificacion-v1':
        raise ValueError('Política de verificación no reconocida')
    return policy, digest


def motor_priority_with_cross(result: dict, cruce: dict | None, *, en_kev=None,
                              expuesto_internet=None) -> dict:
    """Publica prioridad efectiva y el piso sin duplicar la fórmula de riesgo.

    El core ya aplicó pisos propios y documentó las reglas. Para candidatos,
    el nivel de INVESTIGACIÓN que el core atribuye a una señal KEV declarada
    se etiqueta como tal, sin convertir KEV en verificado.
    """
    result = copy.deepcopy(result)
    raw = result.get('prioridad_operativa')
    if raw is None:
        # Casos excluidos/planificados nunca deben revivirse mediante un piso.
        result.update(prioridad_final=None, prioridad_piso_efectivo=None,
                      origen_piso=None, prioridad_motor_antes_piso_cruce=None,
                      probabilidad_tamizaje=None, impacto_tamizaje=None)
        return result
    if not isinstance(raw, str) or raw not in ('P1','P2','P3','P4'):
        raise ValueError('Prioridad del core fuera de P1-P4')
    base = int(raw[1:])
    floors = []
    codes = {x.get('regla') for x in result.get('razones', [])}
    if 'PISO_KEV' in codes:
        floors.append((1,'kev'))
    if 'PISO_EPSS_PUBLICO' in codes:
        floors.append((2,'epss'))
    if 'PISO_CVSS_PUBLICO' in codes:
        floors.append((2,'cvss_exposicion'))
    if result.get('estado_evaluacion') == 'verification_required' and en_kev is True:
        # Equivale a la propia regla de investigación del core, no a una
        # constatación de explotación o aplicabilidad del hallazgo.
        if expuesto_internet is True and base == 1:
            floors.append((1,'kev'))
        elif base <= 2:
            floors.append((2,'kev'))
    if cruce is not None and cruce.get('prioridad_piso') is not None:
        p = cruce['prioridad_piso']
        if isinstance(p, bool) or not isinstance(p,int) or not 1 <= p <= 4:
            raise ValueError('Piso del cruce fuera de P1-P4')
        floors.append((p,'cruce'))
    floor = min((x for x,src in floors), default=None)
    origin = next((src for x,src in floors if x == floor), None) if floor else None
    final = min(base, floor) if floor is not None else base
    # R=PxI del core se conserva COMPLETO bajo los detalles, mientras la
    # interfaz v2.1 expone el ordinal que requiere el adaptador.
    inherent = result.get('riesgo_inherente')
    residual = result.get('riesgo_residual')
    if inherent is not None:
        if not isinstance(inherent, dict) or 'score' not in inherent:
            raise ValueError('Formato original de riesgo inherente inesperado')
        result['riesgo_inherente_detalle'] = inherent
        result['riesgo_inherente'] = inherent['score']
    if residual is not None:
        if not isinstance(residual, dict) or 'score' not in residual:
            raise ValueError('Formato original de riesgo residual inesperado')
        result['riesgo_residual_detalle'] = residual
        result['riesgo_residual'] = residual['score']
    result['probabilidad_tamizaje'] = result.get('probabilidad_tamizaje')
    result['impacto_tamizaje'] = inherent['impact'] if inherent else None
    result['prioridad_motor_antes_piso_cruce'] = raw
    result['prioridad_final'] = final
    result['prioridad_piso_efectivo'] = floor
    result['origen_piso'] = origin
    result['prioridad_operativa'] = 'P' + str(final)
    if cruce is not None and cruce.get('prioridad_piso') is not None:
        result.setdefault('razones', []).append({
            'regla':'PISO_CRUCE_CONSIDERADO',
            'explicacion':f"Piso del cruce P{cruce['prioridad_piso']}; motor antes de ese piso P{base}; final P{final}.",
            'evidencias':[]})
    if final != base:
        result.setdefault('razones', []).append({
            'regla':'PISO_CRUCE_APLICADO',
            'explicacion':f'Prioridad de investigación/tratamiento del motor P{base} ajustada a P{final} por piso del cruce; no se altera P/I/R.',
            'evidencias':[]})
    return result
