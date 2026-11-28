"""Contexto y estados verificables del contrato Bedrock v2.1 RC1.

No eleva la calidad de evidencia sin procedencia positiva. Mantiene todas
las columnas originales del motor en su bloque de auditoría separado.
"""
from __future__ import annotations
from datetime import datetime, timezone
from .agent_context_v2 import build_context, _dt, _iso


def _evidence(status, source, method=None, date=None, reference=None):
    return {'estado':status, 'fuente':source, 'referencia':reference,
            'fecha_verificacion':date, 'metodo':method}


def build_v21_context(row:dict, *, assessed_at:str, dependencies_read:bool,
                      history_read:bool) -> tuple[dict,dict|None,dict, str|None]:
    ctx, old, evidence = build_context(row,assessed_at=assessed_at,
                                       dependencies_read=dependencies_read,
                                       history_read=history_read)
    dt = _dt(assessed_at)
    today = dt.date()
    rec = _dt(row.get('recertificado_en')) if history_read else None
    recdays = (today-rec.date()).days if rec else None
    if not history_read:
        state_inv = None
        v_inv = _evidence('no_consultable','recertificaciones')
    elif rec is None:
        state_inv = None
        v_inv = _evidence('desconocido','recertificaciones')
    elif rec > dt or recdays > 90:
        state_inv = 'no_vigente'
        v_inv = _evidence('declarado_sin_evidencia','recertificaciones','recertificacion',rec.date().isoformat())
    else:
        state_inv = 'vigente_sin_conciliar'
        v_inv = _evidence('declarado_sin_evidencia','recertificaciones','recertificacion',rec.date().isoformat())
    ctx['inventario_estado'] = state_inv
    ctx['verificacion'] = {
        'exposicion': _evidence('desconocido' if ctx['expuesto_internet'] is None else 'declarado_sin_evidencia', 'despliegues'),
        'dependencias': (_evidence('verificado','despliegue_dependencias','consulta_bd',today.isoformat())
                          if dependencies_read and ctx['dependientes_directos'] is not None else
                          _evidence('no_consultable' if not dependencies_read else 'desconocido','despliegue_dependencias')),
        'inventario':v_inv,
        'cvss':_evidence('declarado_sin_evidencia' if ctx.get('cvss_metricas') else 'desconocido','nvd'),
        'kev':_evidence('declarado_sin_evidencia' if ctx.get('en_kev') is True else 'desconocido','cisa_kev'),
        'epss':_evidence('desconocido' if ctx.get('epss') is None else 'declarado_sin_evidencia','first_epss')
    }
    epss_date = ctx.get('epss_fecha')
    if ctx.get('epss') is None or ctx.get('epss_percentil') is None or not epss_date:
        # Preserve raw value for audit; consumer must not treat incomplete EPSS as 0.
        ctx['epss_dato_original'] = {'puntaje':ctx.get('epss'),'percentil':ctx.get('epss_percentil'),
                                     'fecha':epss_date}
        ctx['epss'] = None
        ctx['epss_percentil'] = None
        ctx['verificacion']['epss']['estado']='desconocido'
    elif epss_date > today.isoformat():
        ctx['epss_fecha_posterior'] = epss_date
        ctx['epss_dato_original'] = {'puntaje':ctx.get('epss'),'percentil':ctx.get('epss_percentil'),
                                     'fecha':epss_date}
        ctx['epss'] = None
        ctx['epss_percentil'] = None
        ctx['verificacion']['epss']['estado']='desconocido'
        evidence['epss_fecha_posterior_a_evaluacion']=True
    # Sin historial visible no se crea una prioridad anterior ficticia.
    has_cross = bool(history_read and old.get('disponible'))
    if has_cross:
        cruce = dict(old)
        cruce['corrida_id_origen'] = old['corrida_id']
        cruce['fecha'] = old['evaluado_en']
        cruce.pop('motivo',None)
        absence = None
    else:
        cruce = None
        absence = 'sin_historial' if history_read else 'no_consultable'
    return ctx,cruce,evidence,absence
