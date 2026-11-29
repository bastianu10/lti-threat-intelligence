"""
API de datos del panel (Lambda dentro de la red de la base). Solo lee, con el usuario u_dashboard y seguridad por fila.
Tambien guarda la foto diaria de numeros (tabla metricas_diarias) cuando Step Functions la invoca con {"accion": "snapshot"}.

Rutas (API Gateway HTTP, con Cognito delante):
  GET  /api/resumen            numeros de las tarjetas, distribucion por prioridad y cambio contra hace 7 dias
  GET  /api/tendencia?dias=30  serie diaria por prioridad (desde metricas_diarias)
  GET  /api/hallazgos?limite=8 hallazgos abiertos ordenados por prioridad
  GET  /api/recursos           recursos de AWS sin registrar (?estado=sin_registrar|registrado)
  GET  /api/cobertura          cobertura del CMDB por tipo de recurso
  GET  /api/por-criticidad     hallazgos abiertos por criticidad del activo
  GET  /api/ambiguos           casos que el cruce determinista no pudo decidir (aun no se guardan)
  GET  /api/bandeja            bandeja HITL de solo lectura: hallazgos por estado + bitacora de decisiones
  GET  /api/catalogo           hallazgos abiertos + motor sombra + asesoria (por hallazgo_id), con procedencia
  GET  /api/dependencias?hallazgo=<uuid>  activo, responsables y dependencias a 2 saltos (H + I)
  GET  /api/historial          cohortes por dia de deteccion (R)
  GET  /api/yo                 la persona de la sesión (por su JWT), para «Mis pendientes»
  GET  /api/decision-opciones?hallazgo=<uuid>  estado, dueño, transiciones que puede aplicar la persona, historial
  POST /api/decisiones         decisión del DUEÑO (u_panel_decision; la base valida dueño, justificación, vencimiento)
  POST /api/retroalimentacion  calificación de una asesoría (útil/parcial/incorrecta + motivos de lista cerrada)
  GET  /api/retroalimentacion-resumen  calidad de las asesorías según las personas
  GET  /api/transiciones       matriz 4x4 de prioridad oficial -> motor sombra (solo lectura, 'no comparable' si falta)
  GET  /api/inventario-opciones  duenos, equipos, dominios y enums para el alta de activos (solo lectura)
  POST /api/activos            alta de un activo en el inventario (SOLO admin; escritura acotada con u_panel_alta)
  GET  /api/reporte-semanal    resumen semanal de los ultimos 7 dias (postura, plazos, KEV, agente)
  GET  /api/asesoria?hallazgo=<uuid>  asesoria del agente (no vinculante) para un hallazgo del tenant

La lista de usuarios (solo lectura, solo admin) vive en api_sistema.py (GET /api/sistema/usuarios),
porque esa Lambda corre FUERA de la VPC y puede hablar con la API de Cognito.
"""
import datetime
import decimal
import json
import os
import re
import ssl
import uuid

import lti_db

TENANT = os.environ.get("TENANT_ID", lti_db.TENANT_LYFT)


USUARIO_BD = "u_dashboard"
AQUI = os.path.dirname(os.path.abspath(__file__))
_rds = None


def _contexto_tls():
    """H1b (v10): TLS con validacion completa (cadena de la CA de RDS + nombre del host), como el notificador.
    Antes se usaba lti_db.conectar con CERT_NONE: cifraba, pero no autenticaba al servidor."""
    ruta = os.environ.get("DB_CA_BUNDLE") or os.path.join(AQUI, "rds-ca-bundle.pem")
    if not os.path.isfile(ruta):
        raise RuntimeError("No se encontro el certificado de las CA de RDS")
    ctx = ssl.create_default_context(cafile=ruta)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _clave(host, usuario):
    """H1 (v10): con DB_AUTH_MODE=iam la clave es un token de 15 min firmado localmente con el rol de la Lambda
    (no requiere red ni secretos). password_env solo existe para reversion y pruebas locales."""
    global _rds
    modo = os.environ.get("DB_AUTH_MODE", "password_env")
    if modo == "iam":
        if _rds is None:
            import boto3
            _rds = boto3.client("rds")
        return _rds.generate_db_auth_token(DBHostname=host, Port=5432, DBUsername=usuario,
                                           Region=os.environ.get("AWS_REGION"))
    if modo == "password_env":
        return os.environ["DB_PASSWORD"]
    raise RuntimeError("DB_AUTH_MODE invalido")


def _con(usuario=USUARIO_BD):
    # usuario por defecto: u_dashboard (solo lectura). Para el alta de activos se usa u_panel_alta (solo INSERT).
    import pg8000.native as pg
    host = os.environ["DB_HOST"]
    ctx = None if os.environ.get("LTI_SIN_SSL") else _contexto_tls()   # LTI_SIN_SSL: solo base local de pruebas
    con = pg.Connection(usuario, host=host, port=5432, database="lti", password=_clave(host, usuario),
                        ssl_context=ctx, timeout=10)
    con.run("SET TIME ZONE 'UTC'")
    con.run("SELECT set_config('app.tenant_id', :t, false)", t=TENANT)   # RLS: igual que lti_db.conectar
    return con


def _q(con, sql, **p):
    filas = con.run(sql, **p)
    cols = [c["name"] for c in (con.columns or [])]
    return [dict(zip(cols, f)) for f in filas]


def _json(o):
    if isinstance(o, decimal.Decimal):
        return float(o)
    if isinstance(o, (datetime.date, datetime.datetime)):
        return o.isoformat()
    if isinstance(o, uuid.UUID):
        return str(o)
    raise TypeError(type(o))


def _resp(codigo, cuerpo):
    return {"statusCode": codigo, "headers": {"content-type": "application/json", "cache-control": "no-store"},
            "body": json.dumps(cuerpo, default=_json)}


def _entero(valor, defecto, minimo, maximo):
    try:
        return max(minimo, min(maximo, int(valor)))
    except (TypeError, ValueError):
        return defecto


def calcular(con):
    """Numeros de hoy, tal como estan ahora en la base."""
    h = _q(con, """
        SELECT count(*) FILTER (WHERE prioridad_final = 1)                          AS criticas,
               count(*) FILTER (WHERE prioridad_final = 2)                          AS altas,
               count(*) FILTER (WHERE prioridad_final = 3)                          AS medias,
               count(*) FILTER (WHERE prioridad_final = 4)                           AS bajas,
               count(*) FILTER (WHERE prioridad_final IS NULL)                       AS sin_prioridad,
               count(*) FILTER (WHERE en_kev)                                       AS kev,
               count(*) FILTER (WHERE epss >= 0.5)                                  AS epss_alto,
               count(*) FILTER (WHERE fecha_limite <= current_date + 2)             AS sla_por_vencer
          FROM v_lista_oficial WHERE NOT es_cerrado AND NOT no_aplica""")[0]
    h["activos_expuestos"] = con.run(
        "SELECT count(DISTINCT activo_id) FROM despliegues WHERE expuesto_internet AND dado_de_baja_en IS NULL")[0][0]
    h["activos_total"] = con.run("SELECT count(*) FROM activos WHERE dado_de_baja_en IS NULL")[0][0]
    h["sin_registrar"] = con.run(
        "SELECT count(*) FROM recursos_descubiertos WHERE estado = 'sin_registrar' AND desaparecido_en IS NULL")[0][0]
    return h


def snapshot(con):
    m = calcular(con)
    # sin_prioridad no tiene columna en metricas_diarias (aun); se excluye del INSERT.
    ins = {k: m[k] for k in m if k != "sin_prioridad"}
    con.run("""
        INSERT INTO metricas_diarias (tenant_id, dia, criticas, altas, medias, bajas, kev, epss_alto, sla_por_vencer,
                                      activos_expuestos, activos_total, sin_registrar)
        VALUES (:t, current_date, :criticas, :altas, :medias, :bajas, :kev, :epss_alto, :sla_por_vencer,
                :activos_expuestos, :activos_total, :sin_registrar)
        ON CONFLICT (tenant_id, dia) DO UPDATE SET
            criticas = EXCLUDED.criticas, altas = EXCLUDED.altas, medias = EXCLUDED.medias, bajas = EXCLUDED.bajas,
            kev = EXCLUDED.kev, epss_alto = EXCLUDED.epss_alto, sla_por_vencer = EXCLUDED.sla_por_vencer,
            activos_expuestos = EXCLUDED.activos_expuestos, activos_total = EXCLUDED.activos_total,
            sin_registrar = EXCLUDED.sin_registrar, calculado_en = now()""", t=TENANT, **ins)
    return m


def resumen(con, _p):
    hoy = calcular(con)
    antes = _q(con, "SELECT * FROM metricas_diarias WHERE dia <= current_date - 7 ORDER BY dia DESC LIMIT 1")
    if not antes:   # aun no hay una semana de historia: se compara contra la foto mas vieja que no sea de hoy
        antes = _q(con, "SELECT * FROM metricas_diarias WHERE dia < current_date ORDER BY dia ASC LIMIT 1")
    prev = antes[0] if antes else None
    cambio = {k: (hoy[k] - prev[k] if prev else None)
              for k in ("criticas", "kev", "epss_alto", "activos_expuestos", "sin_registrar", "sla_por_vencer")}
    ag = _q(con, """SELECT coalesce(bool_or(agente_activo), false) AS activo,
                      count(*) FILTER (WHERE NOT es_cerrado AND agente_activo AND NOT evaluado_por_agente) AS pendientes,
                      count(*) FILTER (WHERE NOT es_cerrado AND no_aplica) AS no_aplican
                 FROM v_lista_oficial""")[0]
    return {"agente": ag, "hoy": hoy, "cambio": cambio, "comparado_con": prev["dia"] if prev else None,
            "serie_corta": _q(con, "SELECT dia, criticas, kev, epss_alto, activos_expuestos, sin_registrar, sla_por_vencer "
                                   "FROM metricas_diarias ORDER BY dia DESC LIMIT 14")[::-1]}


def tendencia(con, p):
    d = _entero(p.get("dias"), 30, 1, 365)
    return {"dias": d, "puntos": _q(con, "SELECT dia, criticas, altas, medias, bajas FROM metricas_diarias "
                                         "WHERE dia >= current_date - CAST(:d AS integer) ORDER BY dia", d=d)}


def hallazgos(con, p):
    n = _entero(p.get("limite"), 8, 1, 100)
    return {"items": _q(con, """
        SELECT v.hallazgo_id AS id, v.cve, v.activo_codigo, v.activo, v.criticidad, v.ambiente, v.expuesto_internet,
               v.estado, v.prioridad_final, v.puntaje_riesgo, v.en_kev, v.epss, v.fecha_limite,
               v.requiere_revision_humana, v.evaluado_por_agente, v.no_aplica,
               (v.agente_activo AND NOT v.evaluado_por_agente) AS pendiente_agente,
               (SELECT max(c.puntaje_base) FROM cvss_metricas c WHERE c.cve = v.cve) AS cvss
          FROM v_lista_oficial v
         WHERE NOT v.es_cerrado
         ORDER BY v.prioridad_final NULLS LAST, v.puntaje_riesgo DESC NULLS LAST, v.en_kev DESC, v.detectado_en DESC
         LIMIT CAST(:n AS integer)""", n=n)}


def recursos(con, p):
    est = p.get("estado", "sin_registrar")
    if est not in ("sin_registrar", "registrado", "ignorado"):
        est = "sin_registrar"
    return {"items": _q(con, """
        SELECT tipo, nombre, region, etiqueta_activo, estado, primera_vez, ultima_vez
          FROM recursos_descubiertos
         WHERE estado = :e AND desaparecido_en IS NULL
         ORDER BY primera_vez DESC LIMIT 100""", e=est)}


def cobertura(con, _p):
    return {"items": _q(con, """
        SELECT tipo, count(*) AS total,
               count(*) FILTER (WHERE estado = 'registrado')    AS registrados,
               count(*) FILTER (WHERE estado = 'sin_registrar') AS sin_registrar
          FROM recursos_descubiertos
         WHERE desaparecido_en IS NULL AND estado <> 'ignorado'
         GROUP BY tipo ORDER BY tipo""")}


def por_criticidad(con, _p):
    return {"items": _q(con, "SELECT criticidad, count(*) AS total FROM v_lista_oficial "
                             "WHERE NOT es_cerrado AND NOT no_aplica GROUP BY criticidad ORDER BY criticidad DESC")}


def ambiguos(_con, _p):
    return {"items": [], "nota": "El cruce todavia no guarda los casos ambiguos; los recibira el agente."}


# Bandeja human-in-the-loop (P2.2): SOLO LECTURA. Muestra los hallazgos por estado del flujo de
# decision y la bitacora inmutable (tabla decisiones, via v_decisiones_historial). El panel no escribe
# decisiones: las registra el dueno autenticado por el flujo documentado (queda auditado en la base).
ESTADOS_HITL = ("pendiente_aprobacion_dueno", "confirmado", "en_remediacion",
                "remediado", "falso_positivo", "riesgo_aceptado")


def bandeja(con, p):
    limite = _entero(p.get("limite"), 150, 1, 400)
    por_estado = {e: 0 for e in ESTADOS_HITL}
    for f in _q(con, "SELECT estado, count(*) AS n FROM v_lista_oficial GROUP BY estado"):
        if f["estado"] in por_estado:
            por_estado[f["estado"]] = int(f["n"])
    items = _q(con, """
        SELECT v.hallazgo_id AS id, v.cve, v.activo_codigo, v.activo, v.criticidad, v.ambiente,
               v.estado, v.prioridad_final, v.en_kev, v.fecha_limite, v.detectado_en,
               d.decidido_en, d.estado_anterior, coalesce(u.nombre, d.servicio) AS decidido_por,
               d.justificacion
          FROM v_lista_oficial v
          LEFT JOIN LATERAL (
                SELECT dh.decidido_en, dh.estado_anterior, dh.usuario_id, dh.servicio, dh.justificacion
                  FROM v_decisiones_historial dh
                 WHERE dh.hallazgo_id = v.hallazgo_id
                 ORDER BY dh.decidido_en DESC, dh.id DESC LIMIT 1) d ON TRUE
          LEFT JOIN usuarios u ON u.id = d.usuario_id
         WHERE NOT v.es_cerrado
         ORDER BY v.prioridad_final NULLS LAST, v.puntaje_riesgo DESC NULLS LAST, v.detectado_en DESC
         LIMIT CAST(:n AS integer)""", n=limite)
    decisiones = _q(con, """
        SELECT dh.hallazgo_id, dh.estado_anterior, dh.estado_nuevo, dh.decidido_en,
               dh.justificacion, dh.vence_en, coalesce(u.nombre, dh.servicio) AS decidido_por
          FROM v_decisiones_historial dh
          LEFT JOIN usuarios u ON u.id = dh.usuario_id
         ORDER BY dh.decidido_en DESC, dh.id DESC LIMIT 25""")
    return {"estados_orden": list(ESTADOS_HITL), "por_estado": por_estado,
            "items": items, "decisiones": decisiones}


# ---------------------------------------------------------------- Asesoria del agente (solo lectura)
# El agente guarda cada asesoria en S3 curada: agente/<tenant>/<corrida>/<hallazgo>-<sha>.json.
# Controles: (1) el hallazgo debe existir para el tenant (consulta con RLS); (2) la ruta en S3 la arma el
# servidor, nunca el cliente; (3) el documento debe ser del mismo tenant y hallazgo, estar "aceptada" y traer la
# prioridad del motor; (4) se devuelve una LISTA BLANCA de campos, con textos acotados; (5) el navegador los
# escapa al pintarlos. La asesoria NO cambia la prioridad ni el estado: es informativa para el dueno.
RE_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
CORRIDAS_A_BUSCAR = 5
MAX_DOC_BYTES = 512 * 1024
_S3 = None


class ErrorCliente(Exception):
    def __init__(self, codigo, mensaje):
        super().__init__(mensaje)
        self.codigo = codigo


def _s3():
    global _S3
    if _S3 is None:
        import boto3
        from botocore.config import Config
        # Tiempos cortos: la Lambda tiene 30 s y el panel no debe quedarse esperando a S3.
        _S3 = boto3.client("s3", config=Config(connect_timeout=3, read_timeout=5, retries={"max_attempts": 2}))
    return _S3


def _t(v, n=1500):
    return v[:n] if isinstance(v, str) else None


def _ent(v, minimo, maximo):
    return v if isinstance(v, int) and not isinstance(v, bool) and minimo <= v <= maximo else None


def _items(v, campos, n=12):
    out = []
    for x in (v if isinstance(v, list) else [])[:n]:
        if isinstance(x, dict):
            out.append({c: (_t(x.get(c), 600) if not isinstance(x.get(c), int) else _ent(x.get(c), 0, 999))
                        for c in campos})
    return out


def _textos(v, n=12, largo=80):
    return [x[:largo] for x in (v if isinstance(v, list) else [])[:n] if isinstance(x, str)]


def _resumen_asesoria(doc, hid, corrida_id, generado_en, vigente):
    s = doc.get("salida_validada") or {}
    pr = doc.get("prioridad") or {}
    esc = s.get("escenario_riesgo") or {}
    ru = s.get("recomendacion_urgencia") or {}
    rec = doc.get("recomendacion") or {}
    pd = doc.get("propuesta_para_dueno") or {}
    rv = doc.get("revision") or {}
    ent = doc.get("entrada") or {}
    ctx = ent.get("contexto_negocio") or {}
    ev = ent.get("evaluacion_determinista") or {}
    return {
        "disponible": True, "hallazgo_id": hid, "corrida_id": corrida_id, "generado_en": generado_en,
        "vigente": vigente,
        "motor": {"prioridad_final": _ent(pr.get("final"), 1, 4), "prioridad_base": _ent(pr.get("base"), 1, 4),
                  "piso": _ent(pr.get("piso"), 1, 4), "tipo": _t(pr.get("tipo"), 40),
                  "aplicabilidad": _t(ev.get("estado_aplicabilidad"), 40),
                  "version": _t((ent.get("trazabilidad") or {}).get("motor_version"), 60)},
        "motor_reglas": {
            "razones": [{"codigo": x.get("codigo"), "explicacion": _t(x.get("explicacion"), 400)}
                        for x in (ev.get("razones") if isinstance(ev.get("razones"), list) else [])[:15]
                        if isinstance(x, dict) and isinstance(x.get("codigo"), str) and RE_CODIGO_ADV.match(x["codigo"])],
            "advertencias": [x for x in (ev.get("advertencias") if isinstance(ev.get("advertencias"), list) else [])[:30]
                             if isinstance(x, str) and RE_CODIGO_ADV.match(x)],
            "origen_piso": _t(ev.get("origen_piso"), 40) if isinstance(ev.get("origen_piso"), str)
            and RE_CODIGO_ADV.match(ev["origen_piso"]) else None,
            "piso_efectivo": _ent(ev.get("prioridad_piso_efectivo"), 1, 4),
            "escala": _t(ev.get("escala_riesgo"), 30)},
        "explicacion": _t(s.get("explicacion_dashboard"), 2500),
        "escenario": {"amenaza": _t(esc.get("amenaza")), "vector": _t(esc.get("vector_ataque")),
                      "proceso": _t(esc.get("proceso_negocio_afectado")),
                      "consecuencia": _t(esc.get("consecuencia_negocio")),
                      "tecnicas": [x for x in _textos(esc.get("tecnicas_attack"), 8, 20)
                                   if re.match(r"^T\d{4}(\.\d{3})?$", x)]},
        "plan": _items(s.get("plan_accion"), ("orden", "tipo", "descripcion")),
        "controles": _items(s.get("controles_sugeridos"), ("tipo", "descripcion")),
        "mitigacion_temporal": _t(s.get("mitigacion_temporal")),
        "datos_a_verificar": _items(s.get("datos_a_verificar"), ("ruta_campo", "motivo")),
        "observaciones": _items(s.get("observaciones_para_revision"), ("ruta_campo", "observacion")),
        "recomendacion": {"efectiva": _t(rec.get("efectiva"), 30), "propuesta": _t(rec.get("propuesta"), 30),
                          "justificacion": _t(ru.get("justificacion"))},
        "propuesta_dueno": {"probabilidad": _ent(pd.get("probabilidad"), 1, 3), "impacto": _ent(pd.get("impacto"), 1, 3),
                            "condicion": _t(pd.get("condicion"), 60), "estado": _t(pd.get("estado"), 60)},
        "revision": {"requerida": rv.get("requerida") is True, "prioridad": _t(rv.get("prioridad"), 20),
                     "motivos": _textos(rv.get("motivos"), 15, 60)},
        "confianza": s.get("confianza") if isinstance(s.get("confianza"), (int, float)) else None,
        "modelo": _t(doc.get("modelo"), 80),
        "contexto_negocio": {"version": _t(ctx.get("version"), 60), "aprobado": ctx.get("aprobado") is True},
    }


def _documento_valido(doc, hid):
    return (isinstance(doc, dict) and doc.get("hallazgo_id") == hid and doc.get("tenant_id") == TENANT
            and doc.get("estado") == "aceptada" and (doc.get("prioridad") or {}).get("fuente") == "motor")


def asesoria(con, p):
    hid = str(p.get("hallazgo") or "").strip().lower()
    if not RE_UUID.match(hid):
        raise ErrorCliente(400, "Identificador de hallazgo invalido")
    if not _q(con, "SELECT 1 AS ok FROM hallazgos WHERE id = CAST(:h AS uuid)", h=hid):   # RLS: solo el tenant
        raise ErrorCliente(404, "Hallazgo no encontrado")
    bucket = os.environ.get("BUCKET_CURADA")
    if not bucket:
        return {"disponible": False, "motivo": "La asesoria del agente no esta configurada en este entorno"}
    corridas = _q(con, "SELECT id FROM corridas WHERE resultado = 'exito' ORDER BY iniciada_en DESC LIMIT "
                       + str(CORRIDAS_A_BUSCAR))
    for i, c in enumerate(corridas):
        cid = str(c["id"])
        r = _s3().list_objects_v2(Bucket=bucket, Prefix=f"agente/{TENANT}/{cid}/{hid}-", MaxKeys=10)
        objs = [o for o in (r.get("Contents") or []) if o.get("Size", 0) <= MAX_DOC_BYTES]
        if not objs:
            continue
        o = max(objs, key=lambda x: x["LastModified"])
        try:
            doc = json.loads(_s3().get_object(Bucket=bucket, Key=o["Key"])["Body"].read(MAX_DOC_BYTES + 1))
        except ValueError:
            print("asesoria ilegible", {"hallazgo": hid, "corrida": cid})
            continue
        if not isinstance(doc, dict) or not _documento_valido(doc, hid):
            print("asesoria descartada", {"hallazgo": hid, "corrida": cid})
            continue
        return _resumen_asesoria(doc, hid, cid, o["LastModified"], vigente=(i == 0))
    return {"disponible": False, "motivo": "El agente no ha asesorado este hallazgo en las corridas recientes"}


# ---------------------------------------------------------------- resumen semanal (solo lectura)
# Una pagina para direccion: postura, tendencia, plazos, explotacion activa, movimiento, riesgo por proceso de
# negocio (del agente) y decisiones pendientes. Mismos numeros que el panel (lista oficial con RLS). El analisis
# del agente se lee del prefijo FIJO agente/<tenant>/ (lo arma el servidor), se valida documento por documento y
# solo se devuelven campos de una lista blanca. El reporte NO cambia nada: no hay escrituras.
COSTO_POR_CASO_USD = 0.063      # medido en la corrida A5 (98,384 + 18,296 tokens por 9 casos, Claude en Bedrock)
REP_MAX_DOCS = 25               # documentos del agente que se abren por reporte (los mas urgentes)
REP_DIAS_AGENTE = 7
RE_CLAVE_AGENTE = re.compile(r"^agente/[0-9a-f-]{36}/([0-9a-f-]{36})/([0-9a-f-]{36})-[0-9a-f]{16}\.json$")
RECOMENDACIONES = ("escalar", "mantener", "revisar_a_la_baja")


def _semana(hoy):
    a, s, _ = hoy.isocalendar()
    return f"{a}-W{s:02d}"


def _docs_agente(bucket, ahora):
    """{hallazgo_id: (clave, corrida, fecha)} con el documento mas reciente de los ultimos 7 dias, y cuantos hubo."""
    limite = ahora - datetime.timedelta(days=REP_DIAS_AGENTE)
    indice, total, params = {}, 0, {"Bucket": bucket, "Prefix": f"agente/{TENANT}/", "MaxKeys": 1000}
    for _ in range(10):
        r = _s3().list_objects_v2(**params)
        for o in r.get("Contents") or []:
            m = RE_CLAVE_AGENTE.match(o.get("Key", ""))
            f = o.get("LastModified")
            if not m or not f or f < limite or o.get("Size", 0) > MAX_DOC_BYTES:
                continue
            total += 1
            corrida, hid = m.group(1), m.group(2)
            if hid not in indice or f > indice[hid][2]:
                indice[hid] = (o["Key"], corrida, f)
        if not r.get("IsTruncated"):
            break
        params["ContinuationToken"] = r["NextContinuationToken"]
    return indice, total


def _corrida_coherente(doc, corrida, hid):
    """El documento corresponde a la corrida de su ruta en S3. Si el agente REUTILIZO una asesoria vigente, la copia
    vive en la ruta de la corrida nueva pero conserva su corrida_id original; se acepta solo si 'reutilizada' declara
    esa corrida nueva y apunta, dentro del mismo tenant y hallazgo, al documento de la corrida original."""
    if doc.get("corrida_id") == corrida:
        return True
    r = doc.get("reutilizada")
    if not isinstance(r, dict) or r.get("corrida_id") != corrida or not isinstance(r.get("de"), str):
        return False
    m = RE_CLAVE_AGENTE.match(r["de"])
    return bool(m and r["de"].startswith(f"agente/{TENANT}/") and m.group(1) == doc.get("corrida_id")
                and m.group(2) == hid)


def _leer_doc_agente(bucket, indice, hid):
    """(doc, corrida, fecha) del documento mas reciente y valido del hallazgo, o None."""
    if hid not in indice:
        return None
    clave, corrida, fecha = indice[hid]
    try:
        doc = json.loads(_s3().get_object(Bucket=bucket, Key=clave)["Body"].read(MAX_DOC_BYTES + 1))
    except ValueError:
        return None
    if not _documento_valido(doc, hid) or not _corrida_coherente(doc, corrida, hid):
        return None
    return doc, corrida, fecha


def _agente_de(bucket, indice, hid):
    leido = _leer_doc_agente(bucket, indice, hid)
    if not leido:
        return None
    doc = leido[0]
    rec = (doc.get("recomendacion") or {}).get("efectiva") if isinstance(doc.get("recomendacion"), dict) else None
    esc_ = ((doc.get("salida_validada") or {}).get("escenario_riesgo") or {}) if isinstance(doc.get("salida_validada"), dict) else {}
    return {"recomendacion": rec if rec in RECOMENDACIONES else None,
            "proceso": _t(esc_.get("proceso_negocio_afectado"), 140) if isinstance(esc_, dict) else None,
            "consecuencia": _t(esc_.get("consecuencia_negocio"), 220) if isinstance(esc_, dict) else None}


def _min_nivel(a, b):
    """El nivel mas urgente de dos (1 = P1). None = sin prioridad: no se compara ni se imputa."""
    return b if a is None else a if b is None else min(a, b)


def reporte_semanal(con, _p):
    hoy = _q(con, "SELECT current_date AS d")[0]["d"]
    desde = hoy - datetime.timedelta(days=6)
    ahora = datetime.datetime.now(datetime.timezone.utc)
    filas = _q(con, f"""
        SELECT v.hallazgo_id AS id, v.cve, v.activo_codigo, v.ambiente, v.expuesto_internet, v.prioridad_final,
               v.puntaje_riesgo, v.en_kev, v.epss, v.fecha_limite, v.estado, v.dominio_negocio,
               NULL::numeric AS cvss
          FROM v_lista_oficial v WHERE {OFICIAL} {ORDEN}""")
    cves = _por_cve(filas)
    por_p = {str(n): sum(1 for f in filas if f["prioridad_final"] == n) for n in (1, 2, 3, 4)}
    por_p["sin_prioridad"] = sum(1 for f in filas if f["prioridad_final"] is None)
    vencidos = [f for f in filas if f["fecha_limite"] and f["fecha_limite"] < hoy]
    max_dias = max(((hoy - f["fecha_limite"]).days for f in vencidos), default=0)

    # tendencia: foto de hace 7 dias (o la mas vieja disponible) en metricas_diarias, igual que /api/resumen
    serie = _q(con, "SELECT dia, criticas, altas, medias, bajas FROM metricas_diarias "
                    "WHERE dia >= current_date - 13 ORDER BY dia")
    antes = _q(con, "SELECT dia, criticas + altas + medias + bajas AS abiertos, criticas FROM metricas_diarias "
                    "WHERE dia <= current_date - 7 ORDER BY dia DESC LIMIT 1") or \
        _q(con, "SELECT dia, criticas + altas + medias + bajas AS abiertos, criticas FROM metricas_diarias "
                "WHERE dia < current_date ORDER BY dia ASC LIMIT 1")
    prev = antes[0] if antes else None

    mov = _q(con, """
        WITH d AS (
          SELECT x.hallazgo_id, x.decidido_en, e.es_cerrado,
                 lag(e.es_cerrado) OVER (PARTITION BY x.hallazgo_id ORDER BY x.decidido_en, x.id) AS antes_cerrado
            FROM decisiones x JOIN estados_hallazgo e ON e.codigo = x.estado_nuevo)
        SELECT (SELECT count(*) FROM hallazgos WHERE detectado_en >= CAST(:desde AS date)) AS nuevos,
               count(DISTINCT hallazgo_id) FILTER (WHERE es_cerrado AND NOT coalesce(antes_cerrado, false)
                                                     AND decidido_en >= CAST(:desde AS date)) AS cerrados,
               count(DISTINCT hallazgo_id) FILTER (WHERE NOT es_cerrado AND antes_cerrado
                                                     AND decidido_en >= CAST(:desde AS date)) AS reabiertos
          FROM d""", desde=desde)[0]

    # agente: casos de la semana y analisis del documento mas reciente de los CVE mas urgentes
    bucket = os.environ.get("BUCKET_CURADA")
    agente = {"disponible": False, "casos_semana": 0, "costo_estimado_usd": None,
              "recomendaciones": {r: 0 for r in RECOMENDACIONES}}
    por_hallazgo = {}
    if bucket:
        try:
            indice, total = _docs_agente(bucket, ahora)
            abiertos_ids = [str(f["id"]) for f in filas]
            for hid in abiertos_ids[:REP_MAX_DOCS]:
                a = _agente_de(bucket, indice, hid)
                if a:
                    por_hallazgo[hid] = a
                    if a["recomendacion"]:
                        agente["recomendaciones"][a["recomendacion"]] += 1
            agente.update(disponible=True, casos_semana=total,
                          costo_estimado_usd=round(total * COSTO_POR_CASO_USD, 2))
        except Exception as e:          # el reporte sale igual, sin la seccion del agente
            print("reporte: agente no disponible", type(e).__name__)

    id_por_cve = {}
    for f in filas:
        id_por_cve.setdefault(f["cve"], []).append(str(f["id"]))
    top, procesos = [], {}
    for x in cves:
        ases = [por_hallazgo[h] for h in id_por_cve.get(x["cve"], []) if h in por_hallazgo]
        rec = next((a["recomendacion"] for a in ases if a["recomendacion"] == "escalar"), None) or \
            next((a["recomendacion"] for a in ases if a["recomendacion"]), None)
        proc = next((a["proceso"] for a in ases if a.get("proceso")), None)
        cons = next((a["consecuencia"] for a in ases if a.get("consecuencia")), None)
        dias = (x["plazo"] - hoy).days if x["plazo"] else None
        if len(top) < 6:
            top.append({"cve": x["cve"], "prioridad": x["nivel"], "kev": x["kev"], "internet": x["internet"],
                        "fecha_limite": x["plazo"], "dias": dias, "activos": x["activos"][:6],
                        "n_activos": len(x["activos"]), "ia": rec})
        if proc:
            p = procesos.setdefault(proc, {"proceso": proc, "prioridad": x["nivel"], "cves": 0, "kev": False,
                                           "vencido": False, "escalar": 0, "consecuencia": cons})
            p["prioridad"] = _min_nivel(p["prioridad"], x["nivel"])
            p["cves"] += 1
            p["kev"] = p["kev"] or x["kev"]
            p["vencido"] = p["vencido"] or (dias is not None and dias < 0)
            p["escalar"] += 1 if rec == "escalar" else 0
    kev = [x for x in cves if x["kev"]]
    return {
        "periodo": {"desde": desde, "hasta": hoy, "semana": _semana(hoy), "generado_en": ahora.isoformat()},
        "postura": {"abiertos": len(filas), "cves": len(cves), "sistemas": len({f["activo_codigo"] for f in filas}),
                    "por_prioridad": por_p,
                    "cambio_abiertos": (len(filas) - prev["abiertos"]) if prev else None,
                    "cambio_criticas": (int(por_p["1"]) - prev["criticas"]) if prev else None,
                    "comparado_con": prev["dia"] if prev else None},
        "serie": serie,
        "plazos": {"en_plazo": len(filas) - len(vencidos), "vencidos": len(vencidos), "max_dias_vencido": max_dias,
                   "pct_en_plazo": round(100 * (len(filas) - len(vencidos)) / len(filas)) if filas else 100,
                   "vencen_7d": sum(1 for f in filas if f["fecha_limite"] and 0 <= (f["fecha_limite"] - hoy).days <= 7)},
        "kev": {"cves": len(kev), "activos": sum(len(x["activos"]) for x in kev),
                "produccion": sum(1 for f in filas if f["en_kev"] and f["ambiente"] == "produccion")},
        "movimiento": {"nuevos": int(mov["nuevos"]), "cerrados": int(mov["cerrados"]), "reabiertos": int(mov["reabiertos"])},
        "top": top,
        "procesos": sorted(procesos.values(),
                           key=lambda p: (p["prioridad"] is None, p["prioridad"] or 0, not p["kev"], -p["cves"]))[:6],
        "decisiones_pendientes": sum(1 for f in filas if f["estado"] == "pendiente_aprobacion_dueno"),
        "agente": agente,
    }


# Matriz de transición de prioridad (P1.5): oficial (cruce/panel) -> motor sombra. SOLO LECTURA.
# El motor sombra se lee del documento más reciente del agente en S3 (acotado por 'tope'); los hallazgos
# sin documento válido del motor se cuentan como 'no comparable'. Es cambio de CLASIFICACIÓN, no remediación.
def _motor_prioridad_de(bucket, indice, hid):
    leido = _leer_doc_agente(bucket, indice, hid)
    if not leido:
        return None
    v = (leido[0].get("prioridad") or {}).get("final")
    return v if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 4 else None


def transiciones(con, p):
    tope = _entero(p.get("tope"), 80, 1, 200)
    filas = _q(con, """
        SELECT v.hallazgo_id AS id, v.prioridad_final, v.cve, v.activo_codigo, v.activo, v.estado, v.en_kev
          FROM v_lista_oficial v WHERE NOT v.es_cerrado AND NOT v.no_aplica
         ORDER BY v.prioridad_final NULLS LAST, v.puntaje_riesgo DESC NULLS LAST
         LIMIT CAST(:n AS integer)""", n=tope)
    total = len(filas)
    matriz = {a: {b: 0 for b in (1, 2, 3, 4)} for a in (1, 2, 3, 4)}
    comparables = escal = reduc = igual = no_comp = 0
    motor_por = {}
    bucket = os.environ.get("BUCKET_CURADA")
    if bucket:
        try:
            indice, _ = _docs_agente(bucket, datetime.datetime.now(datetime.timezone.utc))
            for f in filas:
                pm = _motor_prioridad_de(bucket, indice, str(f["id"]))
                if pm is not None:
                    motor_por[str(f["id"])] = pm
        except Exception as e:                       # la matriz sale igual, marcando todo 'no comparable'
            print("transiciones: agente no disponible", type(e).__name__)
    items = []                                       # un registro por hallazgo, para el drill-down por celda
    for f in filas:
        po, pm = f["prioridad_final"], motor_por.get(str(f["id"]))
        if po is None or pm is None:
            no_comp += 1
        else:
            matriz[po][pm] += 1
            comparables += 1
            escal += pm < po          # número menor = más urgente
            reduc += pm > po
            igual += pm == po
        items.append({"id": str(f["id"]), "cve": f["cve"], "activo_codigo": f["activo_codigo"],
                      "activo": f["activo"], "estado": f["estado"], "en_kev": f["en_kev"],
                      "oficial": po, "motor": pm})
    return {"total": total, "comparables": comparables, "no_comparable": no_comp,
            "escalaciones": int(escal), "reducciones": int(reduc), "sin_cambio": int(igual),
            "matriz": [{"oficial": a, "motor": b, "n": matriz[a][b]} for a in (1, 2, 3, 4) for b in (1, 2, 3, 4)],
            "items": items,
            "nota": "Cambio de clasificación oficial→motor sombra; no implica remediación. El motor opera en modo sombra."}


# ---------------------------------------------------------------- Catalogo analitico (visualizaciones A, B, C, Q)
# Una fila por HALLAZGO abierto (no por CVE ni por activo) de la lista oficial (RDS, con RLS), unida por hallazgo_id
# (clave real; nunca solo por CVE) con el documento mas reciente y valido del motor/agente en S3 (ultimos 7 dias).
# Tres autoridades separadas: 'prioridad_oficial' (cruce determinista, RDS), 'motor' (motor contextual en SOMBRA)
# y 'agente' (asesoria aceptada por el output guard, no vinculante). Sin documento -> motor/agente/evidencia = None:
# el panel lo muestra como "sin evaluacion", nunca como P4, cero ni evidencia negativa. SOLO LECTURA.
CATALOGO_MAX = 300
CATALOGO_HILOS = 8
RE_CODIGO_ADV = re.compile(r"^[A-Za-z0-9_]{3,60}$")
# dimension -> advertencias del motor que indican que esa evidencia NO estaba verificada al evaluar.
# Sin advertencia = el motor no reporto falta ("sin_advertencia"); NO equivale a verificacion positiva.
EVIDENCIA = (("kev", ("KEV_NO_VERIFICADO",)),
             ("exposicion", ("EXPOSICION_SIN_EVIDENCIA",)),
             ("inventario", ("INVENTARIO_NO_VIGENTE", "INVENTARIO_SIN_CONCILIAR")),
             ("despliegue", ("ESTADO_DESPLIEGUE_DESCONOCIDO",)),
             ("nvd_cvss", ("CVSS_NO_VERIFICADO_DIARIAMENTE", "ESTADO_NVD_NO_VALIDADO")),
             ("impacto", ("IMPACTO_CIA_NO_ESPECIFICADO",)))
APLICABILIDAD = {"confirmed": "confirmada", "confirmada": "confirmada", "candidate": "sin_confirmar",
                 "not_applicable": "no_aplica", "no_aplica": "no_aplica"}


def _codigos(v, n=40):
    return [x for x in (v if isinstance(v, list) else [])[:n] if isinstance(x, str) and RE_CODIGO_ADV.match(x)]


def _evidencia(eval_det):
    adv = set(_codigos(eval_det.get("advertencias")))
    out = {dim: ("sin_verificar" if adv.intersection(codigos) else "sin_advertencia") for dim, codigos in EVIDENCIA}
    ap = eval_det.get("estado_aplicabilidad")
    out["aplicabilidad"] = APLICABILIDAD.get(ap, "desconocida") if isinstance(ap, str) else "desconocida"
    return out


RE_TIPO = re.compile(r"^[a-z_]{3,30}$")


def _valoracion(pd, aplicabilidad):
    """D (P x I): la propuesta del agente solo es VALIDA si trae P e I enteros 1..3, la aplicabilidad esta confirmada
    y no esta condicionada. Si no, NO se devuelven P ni I (para que el panel no pueda pintarlos): solo el estado."""
    p, i = _ent(pd.get("probabilidad"), 1, 3), _ent(pd.get("impacto"), 1, 3)
    cond = pd.get("condicion") if isinstance(pd.get("condicion"), str) else None
    if p is None or i is None:
        return {"estado": "sin_valoracion", "p": None, "i": None, "condicion": None}
    if aplicabilidad != "confirmada" or (cond and cond.startswith("condicionada")):
        return {"estado": "condicionada", "p": None, "i": None,
                "condicion": cond if cond and RE_CODIGO_ADV.match(cond) else "aplicabilidad_sin_confirmar"}
    return {"estado": "valida", "p": p, "i": i, "condicion": None}


def _por_tipo(v):
    """K: cuenta ACCIONES (no hallazgos) por su campo estructurado 'tipo'."""
    c = {}
    for x in (v if isinstance(v, list) else [])[:20]:
        t = x.get("tipo") if isinstance(x, dict) else None
        if isinstance(t, str) and RE_TIPO.match(t):
            c[t] = c.get(t, 0) + 1
    return c


def _fila_catalogo(doc, corrida, fecha):
    """Campos de lista blanca del documento del motor/agente para el catalogo."""
    pr = doc.get("prioridad") if isinstance(doc.get("prioridad"), dict) else {}
    ent = doc.get("entrada") if isinstance(doc.get("entrada"), dict) else {}
    ev = ent.get("evaluacion_determinista") if isinstance(ent.get("evaluacion_determinista"), dict) else {}
    traz = ent.get("trazabilidad") if isinstance(ent.get("trazabilidad"), dict) else {}
    rec = doc.get("recomendacion") if isinstance(doc.get("recomendacion"), dict) else {}
    rv = doc.get("revision") if isinstance(doc.get("revision"), dict) else {}
    pd = doc.get("propuesta_para_dueno") if isinstance(doc.get("propuesta_para_dueno"), dict) else {}
    sv = doc.get("salida_validada") if isinstance(doc.get("salida_validada"), dict) else {}
    ap = ev.get("estado_aplicabilidad")
    motor = {"prioridad": _ent(pr.get("final"), 1, 4), "base": _ent(pr.get("base"), 1, 4),
             "piso": _ent(pr.get("piso"), 1, 4), "tipo": _t(pr.get("tipo"), 40),
             "aplicabilidad": _t(ap, 40) if isinstance(ap, str) and RE_CODIGO_ADV.match(ap) else None,
             "version": _t(traz.get("motor_version"), 60)}
    r = rec.get("efectiva")
    agente = {"guard": "aceptada",                     # _documento_valido ya exige estado == "aceptada"
              "guard_version": _t(doc.get("guard_version"), 40),
              "recomendacion": r if r in RECOMENDACIONES else None,
              "revision_requerida": rv.get("requerida") is True,
              "motivos": _codigos(rv.get("motivos"), 15),
              "condicion": _t(pd.get("condicion"), 60), "estado_propuesta": _t(pd.get("estado"), 60),
              "n_verificar": len(sv.get("datos_a_verificar")) if isinstance(sv.get("datos_a_verificar"), list) else None,
              "corrida_id": corrida, "generado_en": fecha.isoformat() if fecha else None,
              "reutilizada": isinstance(doc.get("reutilizada"), dict)}
    evid = _evidencia(ev)
    agente["valoracion"] = _valoracion(pd, evid["aplicabilidad"])
    agente["acciones"] = {"plan": _por_tipo(sv.get("plan_accion")), "controles": _por_tipo(sv.get("controles_sugeridos"))}
    return motor, agente, evid


def catalogo(con, p):
    tope = _entero(p.get("tope"), CATALOGO_MAX, 1, CATALOGO_MAX)
    filas = _q(con, """
        SELECT v.hallazgo_id AS id, v.cve, v.activo_codigo, v.activo, v.criticidad, v.ambiente, v.expuesto_internet,
               v.estado, v.prioridad_final AS prioridad_oficial, v.puntaje_riesgo, v.en_kev, v.epss, v.fecha_limite,
               v.detectado_en, v.no_aplica, v.dominio_negocio, u.nombre AS dueno, v.dueno_id,
               v.vendor, v.producto, v.version,
               (SELECT max(c.puntaje_base) FROM cvss_metricas c WHERE c.cve = v.cve) AS cvss
               , e.nombre AS equipo
          FROM v_lista_oficial v
          LEFT JOIN usuarios u ON u.id = v.dueno_id
          LEFT JOIN activos a ON a.id = v.activo_id
          LEFT JOIN equipos e ON e.id = a.equipo_id
         WHERE NOT v.es_cerrado
         ORDER BY v.prioridad_final NULLS LAST, v.puntaje_riesgo DESC NULLS LAST, v.detectado_en DESC, v.hallazgo_id
         LIMIT CAST(:n AS integer)""", n=tope)
    ahora = datetime.datetime.now(datetime.timezone.utc)
    bucket = os.environ.get("BUCKET_CURADA")
    leidos, agente_error, docs_ventana = {}, None, 0
    if not bucket:
        agente_error = "La lectura del motor/agente no esta configurada en este entorno"
    else:
        try:
            indice, docs_ventana = _docs_agente(bucket, ahora)
            ids = [str(f["id"]) for f in filas if str(f["id"]) in indice]
            from concurrent.futures import ThreadPoolExecutor
            _s3()                                   # un solo cliente, creado antes de los hilos
            with ThreadPoolExecutor(max_workers=CATALOGO_HILOS) as ex:
                for hid, r in zip(ids, ex.map(lambda h: _leer_doc_agente(bucket, indice, h), ids)):
                    if r:
                        leidos[hid] = r
        except Exception as e:                      # el catalogo sale igual; el panel muestra el fallo
            print("catalogo: motor/agente no disponible", type(e).__name__)
            agente_error = "No se pudo leer el motor/agente; se muestran solo los datos oficiales"
    items, corridas = [], {}
    for f in filas:
        hid = str(f["id"])
        motor = agente = evid = None
        if hid in leidos:
            motor, agente, evid = _fila_catalogo(*leidos[hid])
            c = agente["corrida_id"]
            corridas[c] = max(corridas.get(c) or "", agente["generado_en"] or "")
        po, pm = f["prioridad_oficial"], motor and motor["prioridad"]
        cambio = None if po is None or pm is None else ("sube" if pm < po else "baja" if pm > po else "igual")
        items.append(dict(f, id=hid, motor=motor, agente=agente, evidencia=evid, cambio=cambio))
    return {"meta": {"generado_en": ahora.isoformat(), "unidad": "hallazgo", "total": len(items), "tope": tope,
                     "truncado": len(items) >= tope, "con_motor": len(leidos), "sin_motor": len(items) - len(leidos),
                     "docs_en_ventana": docs_ventana, "ventana_dias": REP_DIAS_AGENTE, "modo_motor": "sombra",
                     "agente_error": agente_error,
                     "corridas": [{"corrida_id": c, "ultimo": u} for c, u in sorted(corridas.items(),
                                                                                    key=lambda x: x[1], reverse=True)],
                     "fuentes": {"oficial": "RDS · v_lista_oficial (cruce determinista)",
                                 "motor": "S3 · motor contextual en sombra (no oficial)",
                                 "agente": "S3 · asesoria aceptada por output guard (no vinculante)"}},
            "items": items}


# ---------------------------------------------------------------- H + I: dependencias y responsables de un hallazgo
# Relaciones VERIFICADAS de despliegue_dependencias (RDS, sincronizadas desde el inventario/CMDB), a 1 y 2 saltos.
# Una dependencia tecnica NO es compromiso confirmado ni impacto demostrado: el panel no calcula "propagacion".
# Responsables: dueno y equipo del activo (RDS). Dueno del riesgo, implementador y revisor no existen como datos.
DEP_MAX_NODOS = 40


def dependencias(con, p):
    hid = str(p.get("hallazgo") or "").strip().lower()
    if not RE_UUID.match(hid):
        raise ErrorCliente(400, "Identificador de hallazgo invalido")
    centro = _q(con, """
        SELECT v.despliegue_id, v.activo_codigo, v.activo, v.criticidad, v.ambiente, v.dominio_negocio,
               u.nombre AS dueno, e.nombre AS equipo
          FROM v_hallazgos_tablero v
          LEFT JOIN usuarios u ON u.id = v.dueno_id
          LEFT JOIN activos a ON a.id = v.activo_id
          LEFT JOIN equipos e ON e.id = a.equipo_id
         WHERE v.hallazgo_id = CAST(:h AS uuid)""", h=hid)
    if not centro:
        raise ErrorCliente(404, "Hallazgo no encontrado")
    c = centro[0]
    aristas = _q(con, """
        WITH RECURSIVE abajo(desde, hacia, tipo, salto) AS (          -- de que depende el despliegue
            SELECT d.despliegue_id, d.depende_de_id, d.tipo, 1 FROM despliegue_dependencias d
             WHERE d.despliegue_id = CAST(:dp AS uuid)
            UNION
            SELECT d.despliegue_id, d.depende_de_id, d.tipo, a.salto + 1 FROM despliegue_dependencias d
              JOIN abajo a ON d.despliegue_id = a.hacia WHERE a.salto < 2),
        arriba(desde, hacia, tipo, salto) AS (                        -- quien depende del despliegue
            SELECT d.despliegue_id, d.depende_de_id, d.tipo, 1 FROM despliegue_dependencias d
             WHERE d.depende_de_id = CAST(:dp AS uuid)
            UNION
            SELECT d.despliegue_id, d.depende_de_id, d.tipo, a.salto + 1 FROM despliegue_dependencias d
              JOIN arriba a ON d.depende_de_id = a.desde WHERE a.salto < 2)
        SELECT desde, hacia, tipo, salto, 'depende_de' AS direccion FROM abajo
        UNION ALL
        SELECT desde, hacia, tipo, salto, 'dependiente' FROM arriba
        LIMIT 200""", dp=c["despliegue_id"])
    ids, salto, direc = [], {}, {}
    for a in aristas:
        otro = a["hacia"] if a["direccion"] == "depende_de" else a["desde"]
        if otro == c["despliegue_id"]:
            continue
        k = str(otro)
        if k not in salto or a["salto"] < salto[k]:
            salto[k], direc[k] = a["salto"], a["direccion"]
        if k not in ids:
            ids.append(k)
    ids = sorted(ids, key=lambda k: (salto[k], k))[:DEP_MAX_NODOS]
    nodos = []
    if ids:
        nodos = _q(con, """
            SELECT d.id AS despliegue_id, a.codigo AS activo_codigo, a.nombre AS activo, a.criticidad, d.ambiente,
                   (SELECT count(*) FROM v_hallazgos_tablero t WHERE t.despliegue_id = d.id AND NOT t.es_cerrado) AS hallazgos_abiertos,
                   (SELECT min(t.prioridad_final) FROM v_hallazgos_tablero t WHERE t.despliegue_id = d.id AND NOT t.es_cerrado) AS peor_prioridad
              FROM despliegues d JOIN activos a ON a.tenant_id = d.tenant_id AND a.id = d.activo_id
             WHERE d.id = ANY(CAST(:ids AS uuid[]))""", ids="{" + ",".join(ids) + "}")
        for n in nodos:
            k = str(n["despliegue_id"])
            n["salto"], n["direccion"] = salto[k], direc[k]
    return {"hallazgo_id": hid,
            "activo": {k: c[k] for k in ("activo_codigo", "activo", "criticidad", "ambiente", "dominio_negocio")},
            "responsables": {"dueno_activo": c["dueno"], "equipo": c["equipo"],
                             "dueno_riesgo": None, "implementador": None, "revisor_seguridad": None},
            "nodos": sorted(nodos, key=lambda n: (n["direccion"], n["salto"], n["activo_codigo"] or "")),
            "aristas": [{"desde": str(a["desde"]), "hacia": str(a["hacia"]), "tipo": a["tipo"]} for a in aristas],
            "truncado": len(salto) > DEP_MAX_NODOS,
            "fuente": "RDS · despliegue_dependencias (inventario/CMDB), 2 saltos"}


# ---------------------------------------------------------------- R: historial por cohorte (dia de deteccion)
# Cada hallazgo cuenta UNA vez, en la cohorte del dia en que se detecto (no por cada corrida). Cerrado = estado
# terminal actual; cambio de prioridad = mas de un valor en sus evaluaciones deterministas.
def historial(con, _p):
    cohortes = _q(con, """
        SELECT h.detectado_en::date AS dia, count(*) AS detectados,
               count(*) FILTER (WHERE NOT e.es_cerrado) AS abiertos, count(*) FILTER (WHERE e.es_cerrado) AS cerrados,
               count(*) FILTER (WHERE (SELECT count(DISTINCT x.prioridad_final) FROM evaluaciones x
                                        WHERE x.tenant_id = h.tenant_id AND x.hallazgo_id = h.id AND x.ejecucion_id IS NULL) > 1)
                   AS con_cambio_prioridad,
               count(*) FILTER (WHERE EXISTS (SELECT 1 FROM decisiones d WHERE d.tenant_id = h.tenant_id AND d.hallazgo_id = h.id)) AS con_decision
          FROM hallazgos h JOIN estados_hallazgo e ON e.codigo = h.estado
         GROUP BY 1 ORDER BY 1 DESC LIMIT 60""")
    dias_metricas = _q(con, "SELECT count(*) AS n FROM metricas_diarias")[0]["n"]
    return {"cohortes": cohortes, "dias_con_metricas": dias_metricas,
            "suficiente": len(cohortes) >= 14 and dias_metricas >= 14,
            "nota": "Una cohorte = hallazgos detectados el mismo dia; cada hallazgo cuenta una vez."}


# ---------------------------------------------------------------- Alta de activos (P2.1): SOLO admin
# Las opciones del formulario se leen con u_dashboard; la escritura (INSERT) se hace con u_panel_alta
# (rol ti_panel_alta: solo INSERT en activos; la RLS p_tenant aplica WITH CHECK por tenant). u_dashboard
# nunca escribe. El recurso de AWS no queda 'registrado' hasta etiquetarlo activo=<codigo> y resincronizar la CMDB.
USUARIO_ESCRITURA = "u_panel_alta"
TIPOS_ACTIVO = ("servicio", "base_datos", "servidor", "contenedor", "funcion_serverless",
                "aplicacion_movil", "red", "saas", "otro")
CAPAS_ACTIVO = ("presentacion", "aplicacion", "datos", "infraestructura", "red")
CLASIF_ACTIVO = ("publica", "interna", "confidencial", "restringida")
RE_CODIGO = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")


def _es_admin(event):
    claims = (((event.get("requestContext") or {}).get("authorizer") or {}).get("jwt") or {}).get("claims") or {}
    return "admin" in set(re.findall(r"[A-Za-z0-9_-]+", str(claims.get("cognito:groups", ""))))


def _cuerpo(event):
    b = event.get("body") or ""
    if event.get("isBase64Encoded"):
        import base64 as _b64
        b = _b64.b64decode(b).decode("utf-8")
    try:
        d = json.loads(b) if b else {}
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}


def _texto(v, n):
    v = v.strip() if isinstance(v, str) else ""
    return v[:n] if v else None


def inventario_opciones(con, _p):
    """Opciones para el formulario de alta: dueños, equipos, dominios ya usados y los enums del esquema."""
    return {
        "usuarios": _q(con, "SELECT id, nombre, correo FROM usuarios WHERE activo ORDER BY nombre"),
        "equipos": _q(con, "SELECT id, nombre FROM equipos ORDER BY nombre"),
        "dominios": [r["dominio_negocio"] for r in _q(con,
                     "SELECT DISTINCT dominio_negocio FROM activos WHERE dado_de_baja_en IS NULL ORDER BY 1")],
        "tipos": list(TIPOS_ACTIVO), "capas": list(CAPAS_ACTIVO), "clasificaciones": list(CLASIF_ACTIVO),
    }


def crear_activo(event):
    if not _es_admin(event):
        raise ErrorCliente(403, "Solo un administrador puede dar de alta activos")
    d = _cuerpo(event)
    codigo = (d.get("codigo") or "").strip().lower()
    nombre = _texto(d.get("nombre"), 200)
    tipo = d.get("tipo")
    capa = d.get("capa") or None
    dominio = _texto(d.get("dominio_negocio"), 120)
    clasif = d.get("clasificacion_informacion")
    descripcion = _texto(d.get("descripcion"), 2000)
    try:
        criticidad = int(d.get("criticidad"))
    except (TypeError, ValueError):
        criticidad = None
    dueno = (d.get("dueno_id") or "").strip().lower()
    equipo = (d.get("equipo_id") or "").strip().lower() or None
    if not RE_CODIGO.match(codigo):
        raise ErrorCliente(400, "Código inválido: minúsculas, números, punto, guion o guion bajo; 2 a 63 caracteres")
    if not nombre:
        raise ErrorCliente(400, "El nombre es obligatorio")
    if tipo not in TIPOS_ACTIVO:
        raise ErrorCliente(400, "Tipo de activo inválido")
    if capa is not None and capa not in CAPAS_ACTIVO:
        raise ErrorCliente(400, "Capa inválida")
    if not dominio:
        raise ErrorCliente(400, "El dominio de negocio es obligatorio")
    if criticidad is None or not 1 <= criticidad <= 5:
        raise ErrorCliente(400, "La criticidad debe ser un número de 1 a 5")
    if clasif not in CLASIF_ACTIVO:
        raise ErrorCliente(400, "Clasificación de información inválida")
    if not RE_UUID.match(dueno):
        raise ErrorCliente(400, "Debes elegir un dueño")
    if equipo is not None and not RE_UUID.match(equipo):
        raise ErrorCliente(400, "Equipo inválido")
    con = None
    try:
        con = _con(USUARIO_ESCRITURA)
        if _q(con, "SELECT 1 FROM activos WHERE codigo = :c", c=codigo):
            raise ErrorCliente(409, "Ya existe un activo con ese código")
        if not _q(con, "SELECT 1 FROM usuarios WHERE id = CAST(:u AS uuid)", u=dueno):
            raise ErrorCliente(400, "El dueño elegido no existe")
        if equipo and not _q(con, "SELECT 1 FROM equipos WHERE id = CAST(:e AS uuid)", e=equipo):
            raise ErrorCliente(400, "El equipo elegido no existe")
        fila = _q(con, """
            INSERT INTO activos (tenant_id, codigo, nombre, tipo, capa, dominio_negocio, criticidad,
                                 clasificacion_informacion, dueno_id, equipo_id, descripcion)
            VALUES (CAST(:t AS uuid), :cod, :nom, :tipo, :capa, :dom, :crit, :clasif,
                    CAST(:dueno AS uuid), CAST(:equipo AS uuid), :desc)
            RETURNING id, codigo""",
                   t=TENANT, cod=codigo, nom=nombre, tipo=tipo, capa=capa, dom=dominio, crit=criticidad,
                   clasif=clasif, dueno=dueno, equipo=equipo, desc=descripcion)[0]
        return {"ok": True, "id": fila["id"], "codigo": fila["codigo"]}
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass


# ---------------------------------------------------------------- HITL: decisión del dueño y calificación de asesorías
# Lectura con u_dashboard; escritura con u_panel_decision (solo INSERT en decisiones y retroalimentacion_asesoria).
# La identidad sale del JWT validado por API Gateway (claim 'sub' = usuarios.cognito_sub), nunca del cuerpo. La
# autoridad es la base: aplicar_decision() exige que sea el dueño del activo, justificación y vencimiento; aquí solo
# se valida forma y se traducen sus mensajes. No hay texto libre en la calificación: nada llega al modelo.
USUARIO_DECISION = "u_panel_decision"
ESTADOS = ("pendiente_aprobacion_dueno", "confirmado", "en_remediacion", "remediado", "falso_positivo", "riesgo_aceptado")
CALIFICACIONES = ("util", "parcial", "incorrecta")
MOTIVOS_RETRO = ("explicacion_clara", "plan_accionable", "escenario_correcto", "escenario_incorrecto",
                 "aplicabilidad_incorrecta", "plan_no_aplicable", "datos_desactualizados", "prioridad_mal_explicada",
                 "informacion_insuficiente")


def _claims(event):
    return (((event or {}).get("requestContext") or {}).get("authorizer") or {}).get("jwt", {}).get("claims") or {}


def _usuario_actual(con, event):
    sub = str(_claims(event).get("sub") or "").strip().lower()
    if not RE_UUID.match(sub):
        return None
    r = _q(con, "SELECT id, nombre FROM usuarios WHERE cognito_sub = CAST(:s AS uuid) AND activo", s=sub)
    return r[0] if r else None


def _hid(valor):
    hid = str(valor or "").strip().lower()
    if not RE_UUID.match(hid):
        raise ErrorCliente(400, "Identificador de hallazgo invalido")
    return hid


def decision_opciones(con, p, event):
    hid = _hid(p.get("hallazgo"))
    h = _q(con, """SELECT v.estado, v.es_cerrado, v.dueno_id, u.nombre AS dueno FROM v_hallazgos_tablero v
                     LEFT JOIN usuarios u ON u.id = v.dueno_id WHERE v.hallazgo_id = CAST(:h AS uuid)""", h=hid)
    if not h:
        raise ErrorCliente(404, "Hallazgo no encontrado")
    h = h[0]
    yo = _usuario_actual(con, event)
    es_dueno = bool(yo and str(yo["id"]) == str(h["dueno_id"]))
    trans = _q(con, """SELECT hacia, requiere_justificacion, requiere_vencimiento FROM transiciones_estado
                         WHERE desde = :e AND actor = 'dueno' ORDER BY hacia""", e=h["estado"])
    historial = _q(con, """SELECT dh.estado_anterior, dh.estado_nuevo, dh.decidido_en, dh.justificacion, dh.vence_en,
                                coalesce(u.nombre, dh.servicio) AS decidido_por
                           FROM v_decisiones_historial dh LEFT JOIN usuarios u ON u.id = dh.usuario_id
                          WHERE dh.hallazgo_id = CAST(:h AS uuid) ORDER BY dh.decidido_en DESC LIMIT 20""", h=hid)
    try:                                        # la tabla llega con rds_migracion_decisiones_panel.py
        mias = _q(con, """SELECT corrida_id, calificacion, motivos, creado_en FROM retroalimentacion_asesoria
                            WHERE hallazgo_id = CAST(:h AS uuid) AND usuario_id = CAST(:u AS uuid)""",
                  h=hid, u=str(yo["id"])) if yo else []
        retro_ok = True
    except Exception as e:
        print("decision-opciones: retroalimentacion no disponible", type(e).__name__)
        mias, retro_ok = [], False
    return {"hallazgo_id": hid, "estado": h["estado"], "cerrado": h["es_cerrado"],
            "dueno": {"id": h["dueno_id"], "nombre": h["dueno"]}, "usuario": yo, "es_dueno": es_dueno,
            "transiciones": trans if es_dueno else [], "transiciones_existen": bool(trans),
            "historial": historial, "mis_calificaciones": mias, "retroalimentacion_disponible": retro_ok,
            "motivos": list(MOTIVOS_RETRO)}


def _error_bd(e):
    """Traduce errores de la base: los RAISE de aplicar_decision() son mensajes de negocio (se muestran tal cual)."""
    info = e.args[0] if e.args and isinstance(e.args[0], dict) else {}
    codigo, msj = info.get("C"), str(info.get("M") or "")[:300]
    if codigo == "P0001":
        return ErrorCliente(409, msj)
    if codigo == "23505":
        return ErrorCliente(409, "Ya registraste esta calificación para esta asesoría")
    if codigo in ("23514", "22P02", "22007", "22008"):
        return ErrorCliente(400, "Datos inválidos")
    return None


def _escribir(event, sql, **params):
    """INSERT con u_panel_decision y app.usuario_id de la persona autenticada. Sin RETURNING (no puede leer)."""
    lectura = _con()
    try:
        yo = _usuario_actual(lectura, event)
    finally:
        lectura.close()
    if not yo:
        raise ErrorCliente(403, "Tu cuenta no está registrada como usuario del inventario")
    con = None
    try:
        con = _con(USUARIO_DECISION)
        con.run("BEGIN")
        con.run("SELECT set_config('app.usuario_id', :u, true)", u=str(yo["id"]))
        con.run(sql, t=TENANT, **params)
        con.run("COMMIT")
        return yo
    except ErrorCliente:
        raise
    except Exception as e:
        err = _error_bd(e)
        if err:
            raise err
        raise
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass


def crear_decision(event):
    d = _cuerpo(event)
    hid = _hid(d.get("hallazgo_id"))
    estado = d.get("estado_nuevo")
    if estado not in ESTADOS:
        raise ErrorCliente(400, "Estado inválido")
    just = _texto(d.get("justificacion"), 2000) or None
    vence = d.get("vence_en") or None
    if vence is not None:
        try:
            vence = datetime.date.fromisoformat(str(vence)).isoformat()
        except ValueError:
            raise ErrorCliente(400, "Fecha de vencimiento inválida (AAAA-MM-DD)")
    yo = _escribir(event, """INSERT INTO decisiones (tenant_id, hallazgo_id, estado_nuevo, justificacion, vence_en)
                               VALUES (CAST(:t AS uuid), CAST(:h AS uuid), :e, :j, CAST(:v AS date))""",
                   h=hid, e=estado, j=just, v=vence)
    print("decision", {"hallazgo": hid, "estado_nuevo": estado, "usuario": str(yo["id"])})
    return {"ok": True, "hallazgo_id": hid, "estado_nuevo": estado}


def crear_retroalimentacion(event):
    d = _cuerpo(event)
    hid = _hid(d.get("hallazgo_id"))
    corrida = str(d.get("corrida_id") or "").strip().lower()
    if not RE_UUID.match(corrida):
        raise ErrorCliente(400, "Corrida inválida")
    cal = d.get("calificacion")
    if cal not in CALIFICACIONES:
        raise ErrorCliente(400, "Calificación inválida")
    motivos = d.get("motivos") or []
    if not isinstance(motivos, list) or len(motivos) > len(MOTIVOS_RETRO) or any(m not in MOTIVOS_RETRO for m in motivos):
        raise ErrorCliente(400, "Motivos inválidos")
    bucket = os.environ.get("BUCKET_CURADA")
    if bucket:                                  # solo se califica una asesoría que existe y aceptó el guard
        r = _s3().list_objects_v2(Bucket=bucket, Prefix=f"agente/{TENANT}/{corrida}/{hid}-", MaxKeys=5)
        objs = [o for o in (r.get("Contents") or []) if o.get("Size", 0) <= MAX_DOC_BYTES]
        doc = json.loads(_s3().get_object(Bucket=bucket, Key=max(objs, key=lambda o: o["LastModified"])["Key"])["Body"]
                         .read(MAX_DOC_BYTES + 1)) if objs else None
        if not (isinstance(doc, dict) and _documento_valido(doc, hid)):
            raise ErrorCliente(404, "No hay una asesoría aceptada de esa corrida para este hallazgo")
    motivos = sorted(set(motivos))
    _escribir(event, """INSERT INTO retroalimentacion_asesoria (tenant_id, hallazgo_id, corrida_id, calificacion, motivos)
                          VALUES (CAST(:t AS uuid), CAST(:h AS uuid), CAST(:c AS uuid), :cal,
                                  CAST(:m AS text[]))""",
              h=hid, c=corrida, cal=cal, m="{" + ",".join(motivos) + "}")
    return {"ok": True, "hallazgo_id": hid, "corrida_id": corrida, "calificacion": cal, "motivos": motivos}


def retroalimentacion_resumen(con, _p):
    """Calidad de las asesorías según las personas: por calificación y por motivo (unidad: calificación)."""
    por_cal = {r["calificacion"]: r["n"] for r in _q(con, "SELECT calificacion, count(*) AS n FROM retroalimentacion_asesoria GROUP BY 1")}
    por_mot = {r["m"]: r["n"] for r in _q(con, "SELECT unnest(motivos) AS m, count(*) AS n FROM retroalimentacion_asesoria GROUP BY 1")}
    return {"total": sum(por_cal.values()), "por_calificacion": {c: por_cal.get(c, 0) for c in CALIFICACIONES},
            "por_motivo": {m: por_mot.get(m, 0) for m in MOTIVOS_RETRO},
            "asesorias_calificadas": _q(con, "SELECT count(DISTINCT (hallazgo_id, corrida_id)) AS n FROM retroalimentacion_asesoria")[0]["n"]}


def yo(con, _p, event):
    """La persona de la sesión (JWT 'sub' -> usuarios.cognito_sub), para la vista «Mis pendientes». None si no está
    registrada en el inventario."""
    return {"usuario": _usuario_actual(con, event)}


RUTAS_CON_EVENTO = {"decision-opciones": decision_opciones, "yo": yo}


RUTAS = {"resumen": resumen, "tendencia": tendencia, "hallazgos": hallazgos, "recursos": recursos,
         "cobertura": cobertura, "por-criticidad": por_criticidad, "ambiguos": ambiguos,
         "asesoria": asesoria, "reporte-semanal": reporte_semanal, "bandeja": bandeja,
         "transiciones": transiciones, "inventario-opciones": inventario_opciones, "catalogo": catalogo,
         "dependencias": dependencias, "historial": historial, "retroalimentacion-resumen": retroalimentacion_resumen}


# Lista oficial y orden comunes (reporte semanal). Los avisos de Slack los arma lti-notificador-rds
# (produccion/), no esta Lambda: aqui ya no hay alerta/resumen_diario/marcar (P0.1, 28-nov).
# P0.3: la lista oficial no excluye hallazgos por estado del agente; el agente es una dimension separada.
OFICIAL = "NOT v.es_cerrado AND NOT v.no_aplica"
ORDEN = "ORDER BY v.prioridad_final NULLS LAST, v.puntaje_riesgo DESC NULLS LAST, v.epss DESC NULLS LAST, v.cve LIMIT 500"


def _por_cve(filas):
    """Una entrada por vulnerabilidad, con los sistemas afectados, en orden de urgencia."""
    g = {}
    for f in filas:
        # P0.4: sin evaluacion el nivel queda en None (no se imputa P4); se muestra como "sin prioridad".
        x = g.setdefault(f["cve"], {"cve": f["cve"], "nivel": None, "riesgo": 0, "cvss": None, "epss": None,
                                    "kev": False, "internet": False, "plazo": None, "activos": []})
        if f["prioridad_final"] is not None:
            x["nivel"] = f["prioridad_final"] if x["nivel"] is None else min(x["nivel"], f["prioridad_final"])
        x["riesgo"] = max(x["riesgo"], float(f["puntaje_riesgo"] or 0))
        x["cvss"] = f["cvss"] if x["cvss"] is None else x["cvss"]
        x["epss"] = f["epss"] if x["epss"] is None else x["epss"]
        x["kev"] = x["kev"] or bool(f["en_kev"])
        x["internet"] = x["internet"] or bool(f["expuesto_internet"])
        if f["fecha_limite"] and (x["plazo"] is None or f["fecha_limite"] < x["plazo"]):
            x["plazo"] = f["fecha_limite"]
        if f["activo_codigo"] not in x["activos"]:
            x["activos"].append(f["activo_codigo"])
    return sorted(g.values(), key=lambda x: (x["nivel"] is None, x["nivel"] or 0, -x["riesgo"], x["cve"]))


def handler(event, context):
    con = None
    try:
        ruta = (event.get("rawPath") or "").split("/api/", 1)[-1].strip("/")
        metodo = ((event.get("requestContext") or {}).get("http") or {}).get("method", "GET").upper()

        # Alta de activos (admin): escritura acotada con su propia conexión (u_panel_alta).
        if metodo == "POST" and ruta == "activos":
            return _resp(201, crear_activo(event))
        if metodo == "POST" and ruta == "decisiones":
            return _resp(201, crear_decision(event))
        if metodo == "POST" and ruta == "retroalimentacion":
            return _resp(201, crear_retroalimentacion(event))

        con = _con()
        if event.get("accion") == "snapshot":                      # lo llama Step Functions al final del flujo
            m = snapshot(con)
            print("snapshot", m)
            return {"snapshot": m}
        if ruta in RUTAS_CON_EVENTO:
            return _resp(200, RUTAS_CON_EVENTO[ruta](con, event.get("queryStringParameters") or {}, event))
        f = RUTAS.get(ruta)
        if not f:
            return _resp(404, {"error": "ruta desconocida"})
        return _resp(200, f(con, event.get("queryStringParameters") or {}))
    except ErrorCliente as e:                                       # 400/404 con mensaje propio, sin detalle interno
        return _resp(e.codigo, {"error": str(e)})
    except Exception as e:                                          # el detalle queda en CloudWatch, no en la respuesta
        print("ERROR", repr(e))
        return _resp(500, {"error": "No se pudieron leer los datos"})
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass
