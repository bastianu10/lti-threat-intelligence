"""Construccion de mensajes de Slack (puro: sin red ni base). Solo usa campos ESTRUCTURADOS de la base y, para el
analisis del agente, campos de un documento YA validado por el output guard y los guardrails.

v2.1 (audiencia: equipo y jurado): analisis del agente en la alerta (no vinculante), resumen diario con lo urgente
de P1-P3, sin valores "None", EPSS en porcentaje, plazo en dias, plurales correctos y enlace al panel.
v2.2: formato COMPACTO (sin parrafos): diario agrupado por CVE en bloques de 2 lineas, alerta en lineas cortas con la
IA en 3 lineas, y aviso EJECUTIVO SEMANAL que enlaza al reporte del panel (que exige inicio de sesion).
v2.3 (decision del equipo): las alertas de una corrida van en UN mensaje, un bloque por hallazgo con etiquetas
(Prioridad:, Activo:, Ambiente:...) separado por una linea de texto; si no caben en 3,000 caracteres se parten en
mensajes (1/2), (2/2). Nada se descarta en silencio.

Lo que NUNCA entra al mensaje:
  * la descripcion del CVE (texto de feeds externos: no confiable, posible inyeccion);
  * nombres o correos de personas (minimizacion de PII);
  * enlaces distintos del enlace a NVD construido desde un CVE validado y del panel configurado por variable.
"""
from __future__ import annotations

import re
from datetime import date, timedelta

from texto_seguro import CUERPO_MAX, TITULO_MAX, limpiar

RE_CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,7}$")
NIVEL = {1: "CRÍTICA", 2: "ALTA", 3: "MEDIA", 4: "BAJA"}
NIVEL_CORTO = {1: "Crítica", 2: "Alta", 3: "Media", 4: "Baja"}
AMBIENTE = {"produccion": "producción", "pruebas": "pruebas", "escenarios": "escenarios"}
PREFIJO_MOTIVO = {"nuevo_hallazgo": "", "cambio_prioridad": "SUBE A ", "reapertura": "REABIERTO · "}
RECOMENDACION = {"escalar": "propone adelantar la atención (escalar)",
                 "mantener": "propone mantener la prioridad actual",
                 "revisar_a_la_baja": "propone revisar a la baja, sujeto a evidencia del dueño"}
RECOMENDACION_CORTA = {"escalar": "escalar", "mantener": "mantener", "revisar_a_la_baja": "revisar a la baja"}
TIPO_MOTOR = {"investigacion": "de investigación", "remediacion": "de remediación"}
SIN_DATO = "sin dato"
EXPLICACION_MAX = 600
DESTACADO_MAX = 420
VERIFICAR_MAX = 2
SEPARADOR = "— Análisis del agente de IA (no vinculante: el dueño del activo decide) —"


# ---------------------------------------------------------------- utilidades de texto

def _txt(v, n: int) -> str:
    """Texto de una linea; nunca imprime 'None'."""
    t = limpiar(v, n, una_linea=True) if v is not None else ""
    return t or SIN_DATO


def _plural(n: int, singular: str, plural: str) -> str:
    return f"{n} {singular if n == 1 else plural}"


def _nivel(p) -> str:
    return NIVEL.get(p, "SIN PRIORIDAD")


def _si_no(v) -> str:
    return SIN_DATO if v is None else ("sí" if v else "no")


def _a_fecha(v) -> date | None:
    if isinstance(v, date):
        return v
    try:
        return date.fromisoformat(str(v)[:10]) if v else None
    except ValueError:
        return None


def _plazo(v, hoy: date | None) -> str:
    f = _a_fecha(v)
    if f is None:
        return "sin fecha límite"
    if hoy is None:
        return f.isoformat()
    d = (f - hoy).days
    if d < 0:
        return f"{f.isoformat()} (VENCIDO hace {_plural(-d, 'día', 'días')})"
    if d == 0:
        return f"{f.isoformat()} (vence HOY)"
    return f"{f.isoformat()} (en {_plural(d, 'día', 'días')})"


def _epss(v) -> str | None:
    try:
        x = float(v) * 100
    except (TypeError, ValueError):
        return None
    return f"EPSS {x:.1f} %" if x >= 1 else f"EPSS {x:.2f} %"


def _criticidad(v) -> str:
    return f"{v}/5" if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 5 else SIN_DATO


def _componente(f: dict) -> str:
    partes = [limpiar(f.get(k), 50, una_linea=True) for k in ("vendor", "producto", "version") if f.get(k)]
    return " ".join(p for p in partes if p) or SIN_DATO


def _enlace_nvd(cve) -> str | None:
    return f"https://nvd.nist.gov/vuln/detail/{cve}" if isinstance(cve, str) and RE_CVE.match(cve) else None


def _pie_enlaces(cve, panel_url: str | None) -> list[str]:
    enlaces = []
    if panel_url:
        enlaces.append(f"Panel: {panel_url}")
    nvd = _enlace_nvd(cve)
    if nvd:
        enlaces.append(f"NVD: {nvd}")
    return ["", "   ·   ".join(enlaces)] if enlaces else []


# ---------------------------------------------------------------- utilidades v2.2

MES = ["ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic"]
DIA = ["lun", "mar", "mié", "jue", "vie", "sáb", "dom"]


def _corto(f: date) -> str:
    return f"{f.day}-{MES[f.month - 1]}"


def _primera_oracion(texto, n: int = 200) -> str:
    """Primera oracion completa (sin cortar a la mitad); si es muy larga, se corta en una palabra con «…»."""
    t = limpiar(texto, 2000, una_linea=True) if isinstance(texto, str) else ""
    if not t:
        return ""
    fin = re.search(r"(?<=[.;])\s", t[40:])
    o = t[: 40 + fin.start()] if fin else t
    if len(o) <= n:
        return o
    corte = o[: n - 1].rsplit(" ", 1)[0]
    return corte.rstrip(",;:") + "…"


def _recortar(texto, n: int) -> str:
    """Texto de una linea; si no cabe, se corta en la ultima palabra completa (nunca a la mitad de una palabra)."""
    t = limpiar(texto, 2000, una_linea=True) if isinstance(texto, str) else ""
    if len(t) <= n:
        return t
    return t[: n - 1].rsplit(" ", 1)[0].rstrip(",;:.—-") + "…"


def _dias_txt(v, hoy: date | None) -> str:
    f = _a_fecha(v)
    if f is None or hoy is None:
        return "sin plazo"
    d = (f - hoy).days
    return f"VENCIDO hace {d * -1} d" if d < 0 else ("vence HOY" if d == 0 else f"vence en {d} d")


def _agrupar(filas: list[dict], asesorias: dict) -> list[dict]:
    """Un bloque por CVE (varios activos), en orden de urgencia; la IA del activo que proponga escalar, si lo hay."""
    g: dict = {}
    for f in filas:
        cve = f.get("cve")
        x = g.setdefault(cve, {"cve": cve, "p": 9, "kev": False, "limite": None, "activos": [], "ase": None})
        x["p"] = min(x["p"], f.get("prioridad_final") or 9)
        x["kev"] = x["kev"] or bool(f.get("en_kev"))
        fl = _a_fecha(f.get("fecha_limite"))
        if fl and (x["limite"] is None or fl < x["limite"]):
            x["limite"] = fl
        a = _txt(f.get("activo_codigo"), 63)
        if a not in x["activos"]:
            x["activos"].append(a)
        ase = asesorias.get(f.get("hallazgo_id"))
        if ase and (x["ase"] is None or ase.get("recomendacion") == "escalar"):
            x["ase"] = ase
    return sorted(g.values(), key=lambda x: (x["p"], not x["kev"], x["limite"] or date.max, str(x["cve"])))


def _activos_txt(activos: list[str], maximo: int = 3) -> str:
    n = len(activos)
    base = ", ".join(activos[:maximo]) + (f" y {n - maximo} más" if n > maximo else "")
    return (f"{n} activos: " if n > 1 else "") + base


def _linea_ia(ase: dict | None) -> str | None:
    if not ase or not ase.get("recomendacion"):
        return None
    partes = [f"IA: {RECOMENDACION_CORTA[ase['recomendacion']]}"]
    if ase.get("verificar"):
        partes.append("verificar: " + _recortar(ase["verificar"][0], 120))
    return limpiar("↳ " + " · ".join(partes), 170, una_linea=True)


# ---------------------------------------------------------------- analisis del agente (alerta, 3 lineas)

def bloque_agente(asesoria: dict | None, prioridad_oficial) -> list[str]:
    if not asesoria or not (asesoria.get("recomendacion") or asesoria.get("explicacion")):
        return []
    cab = "IA (no vinculante)"
    rec = RECOMENDACION_CORTA.get(asesoria.get("recomendacion"))
    pm = asesoria.get("prioridad_motor")
    partes = [cab + (f": {rec}" if rec else "")]
    if isinstance(pm, int) and pm in NIVEL:
        partes.append(f"motor en sombra P{pm}" + (" (la oficial es la del cruce)" if pm != prioridad_oficial else ""))
    lineas = ["", " · ".join(partes)]
    ver = [_recortar(v, 130) for v in (asesoria.get("verificar") or [])[:VERIFICAR_MAX]]
    lineas += [f"• Verificar: {v}" for v in ver if v]
    lineas.append("Análisis completo: panel → Asesoría → Ver")
    return lineas


# ---------------------------------------------------------------- mensajes

# ---------------------------------------------------------------- alertas agrupadas por corrida (v2.3)

SEP = "━━"
NIVEL_PLURAL = {1: ("crítico", "críticos"), 2: ("alto", "altos"), 3: ("medio", "medios"), 4: ("bajo", "bajos")}
PIE_ALERTAS = "IA = recomendación no vinculante; decide el dueño del activo"


def bloque_alerta(fila: dict, motivo: str, asesoria: dict | None, hoy: date | None, k: int, n: int) -> str:
    cve = _txt(fila.get("cve"), 24)
    activo = _txt(fila.get("activo_codigo"), 63)
    ambiente = AMBIENTE.get(fila.get("ambiente")) or _txt(fila.get("ambiente"), 20)
    p = fila.get("prioridad_final")
    puntaje = fila.get("puntaje_riesgo")
    fl = _a_fecha(fila.get("fecha_limite"))
    senales = ["CISA KEV (explotación activa conocida)" if fila.get("en_kev") else "sin registro en CISA KEV"]
    e = _epss(fila.get("epss"))
    if e:
        senales.append(e)
    lineas = [limpiar(f"{SEP} {k} de {n} · [{PREFIJO_MOTIVO.get(motivo, '')}{_nivel(p)}] {cve} · {activo} ({ambiente}) {SEP}",
                      170, una_linea=True)]
    if motivo == "reapertura":
        lineas.append("REABIERTO: la excepción venció o el CVE entró a KEV; requiere nueva decisión del dueño.")
    elif motivo == "cambio_prioridad":
        lineas.append("La prioridad SUBIÓ desde la última alerta.")
    lineas += [
        f"Prioridad: {_nivel(p)} (P{p})" + (f" · puntaje {float(puntaje):.0f}/100" if puntaje is not None else ""),
        f"Activo: {activo} · dominio {_txt(fila.get('dominio_negocio'), 40)} · criticidad {_criticidad(fila.get('criticidad'))}",
        f"Ambiente: {ambiente} · expuesto a internet: {_si_no(fila.get('expuesto_internet'))}",
        f"Componente: {_componente(fila)}",
        "Señales: " + " · ".join(senales),
        "Atender a más tardar: " + (f"{fl.isoformat()} ({_dias_txt(fl, hoy)})" if fl and hoy else
                                     (fl.isoformat() if fl else "sin fecha límite")),
        f"Revisión humana requerida: {_si_no(fila.get('requiere_revision_humana'))}",
    ]
    if asesoria and asesoria.get("recomendacion"):
        ia = f"IA (no vinculante): {RECOMENDACION_CORTA[asesoria['recomendacion']]}"
        pm = asesoria.get("prioridad_motor")
        if isinstance(pm, int) and pm in NIVEL and pm != p:
            ia += f" · motor en sombra P{pm}"
        if asesoria.get("verificar"):
            ia += " · verificar: " + _recortar(asesoria["verificar"][0], 110)
        lineas.append(limpiar(ia, 220, una_linea=True))
    nvd = _enlace_nvd(fila.get("cve"))
    if nvd:
        lineas.append(f"Detalle público: {nvd}")
    return "\n".join(lineas)


def _conteo_niveles(filas: list[dict]) -> str:
    # P0.4: un valor fuera de 1-4 (nulo) no se imputa como baja: se cuenta aparte.
    c, sin = {}, 0
    for f in filas:
        p = f.get("prioridad_final")
        if p in NIVEL_PLURAL:
            c[p] = c.get(p, 0) + 1
        else:
            sin += 1
    partes = [f"{c[p]} {NIVEL_PLURAL[p][0] if c[p] == 1 else NIVEL_PLURAL[p][1]}" for p in sorted(c)]
    return " · ".join(partes + ([f"{sin} sin prioridad"] if sin else []))


def alertas_agrupadas(entradas: list[dict], asesorias: dict, hoy: date | None, *, panel_url: str | None = None) -> list[dict]:
    """entradas: [{"fila", "motivo", "ids", "completo"}] en orden de urgencia. Devuelve 1 mensaje (o varios si no
    cabe), con un bloque etiquetado por hallazgo; los «no completos» (excedente) van como lineas cortas al final."""
    if not entradas:
        return []
    completos = [e for e in entradas if e["completo"]]
    cortos = [e for e in entradas if not e["completo"]]
    n = len(completos)
    pie = PIE_ALERTAS + (f" · Panel: {panel_url}" if panel_url else "")
    reserva = len(pie) + 4
    partes: list[tuple[list[int], str]] = []
    for k, e in enumerate(completos, 1):
        partes.append((e["ids"], bloque_alerta(e["fila"], e["motivo"], asesorias.get(e["fila"].get("hallazgo_id")),
                                               hoy, k, n)))
    if cortos:
        partes.append(([], f"{SEP} Además, resumidos (detalle en el panel) {SEP}"))
        partes += [(e["ids"], _linea_corta(e["fila"], asesorias.get(e["fila"].get("hallazgo_id")))) for e in cortos]
    grupos, ids, cuerpo = [], [], []
    for pid, texto in partes:
        largo = sum(len(x) + 2 for x in cuerpo) + len(texto) + reserva
        if cuerpo and (largo > CUERPO_MAX or len(ids) + len(pid) > 60):
            grupos.append((ids, cuerpo))
            ids, cuerpo = [], []
        ids, cuerpo = ids + list(pid), cuerpo + [texto]
    grupos.append((ids, cuerpo))
    total = len(entradas)
    base = (f"[ALERTAS] {_plural(total, 'hallazgo', 'hallazgos')} · "
            f"{_conteo_niveles([e['fila'] for e in entradas])}")
    mensajes = []
    for i, (gids, gcuerpo) in enumerate(grupos, 1):
        if not gids:
            continue
        titulo = base + (f" ({i}/{len(grupos)})" if len(grupos) > 1 else "")
        mensajes.append({"ids": gids, "title": limpiar(titulo, TITULO_MAX, una_linea=True),
                         "body": limpiar("\n\n".join(gcuerpo) + "\n\n" + pie, CUERPO_MAX)})
    return mensajes


def alerta(fila: dict, motivo: str, asesoria: dict | None = None, *, hoy: date | None = None,
           panel_url: str | None = None) -> dict:
    """Compatibilidad: una sola alerta con el formato de bloque de la v2.3 (sin ids)."""
    m = alertas_agrupadas([{"fila": fila, "motivo": motivo, "ids": [1], "completo": True}],
                          {fila.get("hallazgo_id"): asesoria} if asesoria else {}, hoy, panel_url=panel_url)[0]
    return {"title": m["title"], "body": m["body"]}


def _linea_corta(f: dict, asesoria: dict | None = None, hoy: date | None = None, *, con_plazo: bool = False) -> str:
    amb = AMBIENTE.get(f.get("ambiente")) or _txt(f.get("ambiente"), 20)
    partes = [f"P{f.get('prioridad_final')} {_txt(f.get('cve'), 24)} · {_txt(f.get('activo_codigo'), 63)} ({amb})"]
    if f.get("en_kev"):
        partes.append("KEV")
    if con_plazo and hoy:
        partes.append(_dias_txt(f.get("fecha_limite"), hoy))
    rec = RECOMENDACION_CORTA.get((asesoria or {}).get("recomendacion"))
    if rec:
        partes.append(f"IA: {rec}")
    return limpiar("• " + " · ".join(partes), 160, una_linea=True)


def consolidado(filas: list[dict], asesorias: dict | None = None, *, panel_url: str | None = None) -> dict:
    """Excedente de alertas inmediatas en un solo mensaje (nunca se descartan en silencio)."""
    asesorias = asesorias or {}
    n = len(filas)
    titulo = limpiar(f"[ALERTAS] {_plural(n, 'hallazgo adicional', 'hallazgos adicionales')} de prioridad media "
                     f"a crítica", TITULO_MAX, una_linea=True)
    cuerpo = (["Superan el límite de mensajes individuales de esta corrida:"]
              + [_linea_corta(f, asesorias.get(f.get("hallazgo_id"))) for f in filas]
              + ([f"", f"Detalle: {panel_url}"] if panel_url else []))
    return {"title": titulo, "body": limpiar("\n".join(cuerpo), CUERPO_MAX)}


def resumen_diario(filas_nuevas: list[dict], panorama: dict, urgentes: list[dict], fecha: str,
                   asesorias: dict | None = None, *, panel_url: str | None = None) -> dict:
    """Diario OPERATIVO y compacto: titular con lo critico, una linea de distribucion y hasta 3 CVE a atender."""
    asesorias = asesorias or {}
    hoy = _a_fecha(fecha)
    total = int(panorama.get("total") or 0)
    venc = int(panorama.get("vencidos") or 0)
    kev = int(panorama.get("kev_cves") or 0)
    dia = f"{DIA[hoy.weekday()]} {_corto(hoy)}" if hoy else fecha
    cab = [_plural(total, "abierto", "abiertos")]
    if venc:
        cab.append(_plural(venc, "VENCIDO", "VENCIDOS"))
    if kev:
        cab.append(f"{kev} CVE en KEV")
    titulo = limpiar(f"[DIARIO] Lyft TI · {dia} · " + " · ".join(cab), TITULO_MAX, una_linea=True)
    por_nivel = " | ".join(f"{NIVEL_CORTO[p]} {int(panorama.get(f'p{p}') or 0)}" for p in (1, 2, 3, 4))
    sin = int(panorama.get("sin_prioridad") or 0)
    if sin:
        por_nivel += f" | Sin prioridad {sin}"
    lineas = [f"{por_nivel}   ·   {_plural(int(panorama.get('sistemas') or 0), 'sistema', 'sistemas')} · "
              f"{_plural(int(panorama.get('cves') or 0), 'CVE', 'CVE')}"]
    pronto = int(panorama.get("pronto") or 0)
    if pronto:
        lineas.append(f"Vencen en 2 días o menos: {pronto}")
    grupos = _agrupar(urgentes, asesorias)[:3]
    lineas += ["", "ATENDER YA"]
    if not grupos:
        lineas.append("Nada de prioridad crítica a media pendiente.")
    for i, x in enumerate(grupos, 1):
        partes = [str(x["cve"]), f"P{x['p']}"] + (["KEV"] if x["kev"] else []) + \
                 [_dias_txt(x["limite"], hoy), _activos_txt(x["activos"])]
        lineas.append(limpiar(f"{i}) " + " · ".join(partes), 170, una_linea=True))
        ia = _linea_ia(x["ase"])
        if ia:
            lineas.append(ia)
    restantes = len(_agrupar(urgentes, asesorias)) - len(grupos)
    if restantes > 0:
        lineas.append(f"… y {_plural(restantes, 'CVE más', 'CVE más')} de prioridad crítica a media en el panel.")
    nuevos = [_linea_corta(f) for f in filas_nuevas]
    lineas += ["", "NUEVOS DE PRIORIDAD BAJA: " + ("ninguno" if not nuevos else str(len(nuevos)))] + nuevos
    lineas += ["", "IA = recomendación no vinculante; decide el dueño del activo"
               + (f" · Detalle: {panel_url}" if panel_url else "")]
    return {"title": titulo, "body": limpiar("\n".join(lineas), CUERPO_MAX)}


def ejecutivo_semanal(panorama: dict, movimiento: dict, urgentes: list[dict], asesorias: dict, hoy: date,
                      *, panel_url: str | None = None) -> dict:
    """Aviso EJECUTIVO semanal: 4 lineas de postura y el enlace al reporte completo del panel (con inicio de sesion).
    El detalle sensible (que sistemas, que versiones) NO viaja por Slack: queda detras de la autenticacion."""
    a_, s_, _ = hoy.isocalendar()
    desde = hoy - timedelta(days=6)
    total = int(panorama.get("total") or 0)
    venc = int(panorama.get("vencidos") or 0)
    pct = round(100 * (total - venc) / total) if total else 100
    rango = (f"{desde.day}–{hoy.day} {MES[hoy.month - 1]}" if desde.month == hoy.month
             else f"{_corto(desde)} a {_corto(hoy)}")
    titulo = limpiar(f"[EJECUTIVO SEMANAL] Lyft TI · semana {s_} ({rango}) · reporte listo",
                     TITULO_MAX, una_linea=True)
    lineas = [
        f"POSTURA: {_plural(total, 'abierto', 'abiertos')} "
        f"({_plural(int(panorama.get('p1') or 0), 'crítico', 'críticos')}) · "
        f"{pct} % dentro de plazo · {_plural(venc, 'vencido', 'vencidos')} · "
        f"{int(panorama.get('kev_cves') or 0)} CVE en KEV"
        + (f" · {int(panorama.get('sin_prioridad') or 0)} sin prioridad" if panorama.get("sin_prioridad") else ""),
        f"MOVIMIENTO 7 D: {_plural(int(movimiento.get('nuevos') or 0), 'nuevo', 'nuevos')} · "
        f"{_plural(int(movimiento.get('cerrados') or 0), 'cerrado', 'cerrados')} · "
        f"{_plural(int(movimiento.get('reabiertos') or 0), 'reabierto', 'reabiertos')}",
        f"DECISIONES PENDIENTES DEL DUEÑO: {int(panorama.get('pendientes_dueno') or 0)}",
    ]
    grupos = _agrupar(urgentes, asesorias)
    proc = next(((x, x["ase"]["proceso"]) for x in grupos if x["ase"] and x["ase"].get("proceso")), None)
    if proc:
        x, nombre = proc
        senal = [f"P{x['p']}"] + (["KEV"] if x["kev"] else []) + (["vencido"] if x["limite"] and x["limite"] < hoy else [])
        lineas.append(limpiar(f"PROCESO MÁS EXPUESTO (IA): {nombre} — " + " · ".join(senal), 200, una_linea=True))
    escalar = sum(1 for x in grupos if x["ase"] and x["ase"].get("recomendacion") == "escalar")
    if escalar:
        lineas.append(f"LA IA PROPONE ESCALAR: {_plural(escalar, 'CVE', 'CVE')} (no vinculante)")
    lineas += ["", "Reporte ejecutivo completo (requiere iniciar sesión): "
               + (f"{panel_url}/#reporte" if panel_url else "panel LTI → Reporte ejecutivo"),
               "Confidencial: no reenviar fuera del equipo."]
    return {"title": titulo, "body": limpiar("\n".join(lineas), CUERPO_MAX)}


def lineas_que_caben(filas: list[dict], encabezado_aprox: int = 1500) -> int:
    """Cuantas lineas cortas caben en un cuerpo sin que se recorte ninguna (encabezado y urgentes incluidos)."""
    total, n = encabezado_aprox, 0
    for f in filas:
        total += 161
        if total > CUERPO_MAX:
            break
        n += 1
    return n
