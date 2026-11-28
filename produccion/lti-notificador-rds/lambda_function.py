"""lti-notificador-rds — Lambda DENTRO de la VPC (llega a RDS; no llega a internet ni a Slack).

Acciones (lista blanca; el evento no puede traer nada mas):
  {"accion": "preparar", "resumen": false}            -> reclama y arma alertas (P1-P3, reaperturas); NO envia nada
  {"accion": "preparar", "resumen": true}             -> lo mismo + resumen diario (estado, urgentes y P4 nuevos)
                                                         ("resumen" es opcional y por omision false: el resumen
                                                          solo sale en la ejecucion de la regla lti-resumen-diario)
  {"accion": "registrar", "resultados": [...]}        -> registra el resultado que devolvio el emisor

Por que dos Lambdas: RDS vive en la VPC sin NAT (sin salida a internet) y Slack esta en internet. Una sola
Lambda no puede alcanzar ambos sin un NAT Gateway (~32 USD/mes). Step Functions las coordina:
preparar (VPC) -> emisor (fuera de VPC) -> registrar (VPC).

Configuracion (variables de entorno, nunca del evento):
  TENANT_ID, DB_HOST, DB_PORT=5432, DB_NAME=lti, DB_USER=u_notificador,
  DB_AUTH_MODE = iam | password_env  (obligatoria, sin valor por omision),  DB_PASSWORD (solo password_env),
  SLACK_CANAL_ID (ID real del canal del webhook, p. ej. C0123456789), CANAL_CLAVE=webhook:principal,
  PRIORIDAD_MAX_INMEDIATA=3, MAX_INDIVIDUALES=10, MAX_INTENTOS=3, LEASE_MINUTOS=15,
  AGENTE_BUCKET (opcional, v2.1: bucket curado donde el agente deja agente/<tenant>/<corrida>/<hallazgo>-<sha>.json;
                 se usa el documento ACEPTADO mas reciente de cada hallazgo, con antiguedad <= AGENTE_MAX_DIAS=7),
  PANEL_URL (opcional, v2.1: https://<host> del panel, para el enlace del mensaje),
  EJECUTIVO_SEMANAL (opcional, v2.2: "0" desactiva el aviso ejecutivo semanal; por omision activo),
  DB_CA_BUNDLE (opcional; por omision rds-ca-bundle.pem junto a este archivo)
"""
from __future__ import annotations

import json
import logging
import os
import re
import ssl
import time
import uuid
from datetime import datetime, timedelta, timezone

import consultas as Q
import mensajes as M
from texto_seguro import limpiar

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

RE_CANAL = re.compile(r"^[CG][A-Z0-9]{8,}$")
RE_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
RE_PANEL = re.compile(r"^https://[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(/[A-Za-z0-9._~-]+)*$")
RE_UUID_T = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
AGENTE_DOC_MAX = 262144          # bytes; los documentos reales pesan ~15 KB
AGENTE_PAGINAS_MAX = 10          # hasta 10,000 objetos listados por invocacion
ESTADOS_ENVIO = {"sent", "invalid_input", "configuration_error", "rate_limited", "slack_rejected",
                 "delivery_unknown", "no_intentado"}
AQUI = os.path.dirname(os.path.abspath(__file__))


class ConfigInvalida(ValueError):
    pass


class EventoInvalido(ValueError):
    pass


# ---------------------------------------------------------------- configuracion

def _entero(nombre: str, defecto: int, lo: int, hi: int) -> int:
    try:
        v = int(os.environ.get(nombre, str(defecto)))
    except ValueError as exc:
        raise ConfigInvalida(f"{nombre}: entero requerido") from exc
    if not lo <= v <= hi:
        raise ConfigInvalida(f"{nombre}: debe estar entre {lo} y {hi}")
    return v


def leer_config() -> dict:
    try:
        tenant = str(uuid.UUID(os.environ.get("TENANT_ID", "")))
    except ValueError as exc:
        raise ConfigInvalida("TENANT_ID: UUID requerido") from exc
    modo = os.environ.get("DB_AUTH_MODE", "")
    if modo not in ("iam", "password_env"):
        raise ConfigInvalida("DB_AUTH_MODE: usar 'iam' (recomendado) o 'password_env'")
    canal = os.environ.get("SLACK_CANAL_ID", "")
    if not RE_CANAL.match(canal):
        raise ConfigInvalida("SLACK_CANAL_ID: ID de canal de Slack (C... o G...)")
    host = os.environ.get("DB_HOST", "").strip()
    if not host or re.fullmatch(r"[0-9.]+", host):
        raise ConfigInvalida("DB_HOST: usar el endpoint DNS de RDS (la validacion TLS del nombre lo exige)")
    bucket = os.environ.get("AGENTE_BUCKET", "").strip() or None
    if bucket is not None and not RE_BUCKET.match(bucket):
        raise ConfigInvalida("AGENTE_BUCKET: nombre de bucket S3 invalido")
    panel = os.environ.get("PANEL_URL", "").strip().rstrip("/") or None
    if panel is not None and not RE_PANEL.match(panel):
        raise ConfigInvalida("PANEL_URL: usar https://<host> (sin parametros ni credenciales)")
    return {
        "tenant": tenant, "modo": modo, "host": host, "puerto": _entero("DB_PORT", 5432, 1, 65535),
        "base": os.environ.get("DB_NAME", "lti"), "usuario": os.environ.get("DB_USER", "u_notificador"),
        "canal_id": canal, "canal_clave": limpiar(os.environ.get("CANAL_CLAVE", "webhook:principal"), 60,
                                                 una_linea=True),
        "pmax": _entero("PRIORIDAD_MAX_INMEDIATA", 3, 1, 4), "max_ind": _entero("MAX_INDIVIDUALES", 10, 1, 25),
        "max_intentos": _entero("MAX_INTENTOS", 3, 1, 10), "lease_min": _entero("LEASE_MINUTOS", 15, 5, 120),
        "bucket": bucket, "panel_url": panel, "agente_max_dias": _entero("AGENTE_MAX_DIAS", 7, 1, 30),
        "semanal": os.environ.get("EJECUTIVO_SEMANAL", "1") != "0",
    }


# ---------------------------------------------------------------- conexion (TLS estricto, sin degradacion)

def contexto_tls() -> ssl.SSLContext:
    ruta = os.environ.get("DB_CA_BUNDLE") or os.path.join(AQUI, "rds-ca-bundle.pem")
    if not os.path.isfile(ruta):
        raise ConfigInvalida(f"No se encontro el certificado de las CA de RDS en {ruta}")
    ctx = ssl.create_default_context(cafile=ruta)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def conectar(cfg: dict):
    import pg8000.native as pg
    if cfg["modo"] == "iam":
        import boto3   # el token se firma localmente (SigV4): no requiere red ni endpoint de Secrets Manager
        clave = boto3.client("rds").generate_db_auth_token(
            DBHostname=cfg["host"], Port=cfg["puerto"], DBUsername=cfg["usuario"],
            Region=os.environ.get("AWS_REGION"))
    else:
        clave = os.environ.get("DB_PASSWORD", "")
        if not clave:
            raise ConfigInvalida("DB_PASSWORD requerido con DB_AUTH_MODE=password_env")
    con = pg.Connection(cfg["usuario"], host=cfg["host"], port=cfg["puerto"], database=cfg["base"],
                        password=clave, ssl_context=contexto_tls(), timeout=10)
    con.run("SET TIME ZONE 'UTC'")
    return con


def _filas(con, sql: str, **params) -> list[dict]:
    datos = con.run(sql, **params)
    nombres = [c["name"] for c in con.columns] if con.columns else []
    return [dict(zip(nombres, f)) for f in datos]


# ---------------------------------------------------------------- analisis del agente (opcional, v2.1)

def _s3_cliente():
    import boto3
    from botocore.config import Config
    return boto3.client("s3", config=Config(connect_timeout=2, read_timeout=3, retries={"max_attempts": 2}))


class AsesoriasAgente:
    """Indice de los documentos del agente, leido UNA vez por invocacion y solo si hace falta.

    El agente escribe agente/<tenant>/<corrida>/<hallazgo>-<sha16>.json. La ruta la arma este codigo (el tenant es
    el de la configuracion) y cada documento se vuelve a validar: hallazgo, tenant, corrida, estado 'aceptada' y
    prioridad del motor. Cualquier problema -> sin analisis (la alerta sale igual: es un enriquecimiento)."""

    def __init__(self, cfg: dict, s3=None, ahora: float | None = None):
        self.cfg, self._s3, self.ahora = cfg, s3, time.time() if ahora is None else ahora
        self._indice: dict | None = None
        self._cache: dict = {}
        self._re = re.compile(rf"^agente/{re.escape(cfg['tenant'])}/({RE_UUID_T})/({RE_UUID_T})-[0-9a-f]{{16}}\.json$")

    def _cliente(self):
        if self._s3 is None:
            self._s3 = _s3_cliente()
        return self._s3

    def _construir_indice(self) -> dict:
        indice: dict = {}
        limite = self.ahora - self.cfg.get("agente_max_dias", 7) * 86400
        params = {"Bucket": self.cfg["bucket"], "Prefix": f"agente/{self.cfg['tenant']}/", "MaxKeys": 1000}
        for _ in range(AGENTE_PAGINAS_MAX):
            r = self._cliente().list_objects_v2(**params)
            for o in r.get("Contents") or []:
                m = self._re.match(o.get("Key", ""))
                fecha = o.get("LastModified")
                if not m or not fecha or o.get("Size", 0) > AGENTE_DOC_MAX or fecha.timestamp() < limite:
                    continue
                corrida, hid = m.group(1), m.group(2)
                if hid not in indice or fecha > indice[hid][2]:
                    indice[hid] = (o["Key"], corrida, fecha)
            if not r.get("IsTruncated"):
                break
            params["ContinuationToken"] = r["NextContinuationToken"]
        return indice

    def de(self, hallazgo_id) -> dict | None:
        if not self.cfg.get("bucket"):
            return None
        try:
            hid = str(uuid.UUID(str(hallazgo_id)))
        except ValueError:
            return None
        if hid in self._cache:
            return self._cache[hid]
        resultado = None
        try:
            if self._indice is None:
                self._indice = self._construir_indice()
            if hid in self._indice:
                clave, corrida, fecha = self._indice[hid]
                obj = self._cliente().get_object(Bucket=self.cfg["bucket"], Key=clave,
                                                 Range=f"bytes=0-{AGENTE_DOC_MAX - 1}")
                resultado = extraer_asesoria(json.loads(obj["Body"].read(AGENTE_DOC_MAX)), hid,
                                             self.cfg["tenant"], corrida, fecha)
        except Exception as exc:   # noqa: BLE001 — nunca bloquea la alerta
            LOG.info("analisis del agente no disponible (%s)", type(exc).__name__)
            if self._indice is None:
                self._indice = {}            # no se reintenta el listado en cada hallazgo de la misma corrida
        self._cache[hid] = resultado
        return resultado

    def para(self, filas) -> dict:
        return {f["hallazgo_id"]: a for f in filas if (a := self.de(f.get("hallazgo_id")))}


def extraer_asesoria(doc, hid: str, tenant: str, corrida: str, fecha) -> dict | None:
    """Lista blanca: solo los campos que muestra el mensaje, saneados y acotados."""
    if not isinstance(doc, dict):
        return None
    pr = doc.get("prioridad") if isinstance(doc.get("prioridad"), dict) else {}
    if (doc.get("hallazgo_id") != hid or doc.get("tenant_id") != tenant or doc.get("corrida_id") != corrida
            or doc.get("estado") != "aceptada" or pr.get("fuente") != "motor"):
        LOG.info("analisis del agente descartado (validacion)")
        return None
    sv = doc.get("salida_validada") if isinstance(doc.get("salida_validada"), dict) else {}
    rec = (doc.get("recomendacion") or {}).get("efectiva") if isinstance(doc.get("recomendacion"), dict) else None
    verificar = []
    for d in sv.get("datos_a_verificar") or []:
        if isinstance(d, dict) and isinstance(d.get("motivo"), str):
            verificar.append(limpiar(d["motivo"], 160, una_linea=True))
    final = pr.get("final")
    return {
        "explicacion": limpiar(sv.get("explicacion_dashboard"), M.EXPLICACION_MAX)
        if isinstance(sv.get("explicacion_dashboard"), str) else "",
        "recomendacion": rec if rec in M.RECOMENDACION else None,
        "prioridad_motor": final if isinstance(final, int) and not isinstance(final, bool) and 1 <= final <= 4 else None,
        "tipo_motor": pr.get("tipo") if pr.get("tipo") in M.TIPO_MOTOR else None,
        "verificar": verificar[: M.VERIFICAR_MAX],
        "proceso": limpiar((sv.get("escenario_riesgo") or {}).get("proceso_negocio_afectado"), 120, una_linea=True)
        if isinstance(sv.get("escenario_riesgo"), dict)
        and isinstance(sv["escenario_riesgo"].get("proceso_negocio_afectado"), str) else None,
        "fecha": fecha.date().isoformat() if hasattr(fecha, "date") else None,
    }


# ---------------------------------------------------------------- preparar

def preparar(con, cfg: dict, *, resumen: bool, ahora: float | None = None, s3=None) -> dict:
    ahora = time.time() if ahora is None else ahora
    lease = f"en_envio:{int(ahora)}"
    t = cfg["tenant"]
    momento = datetime.fromtimestamp(ahora, timezone.utc)
    hoy = momento.date().isoformat()
    dia = momento.date()
    panel = cfg.get("panel_url")
    agente = AsesoriasAgente(cfg, s3, ahora)
    mensajes: list[dict] = []

    def armar_resumen(nuevos: list[dict]) -> dict:
        pano = _filas(con, Q.PANORAMA, tenant=t, hoy=hoy)[0]
        urgentes = _filas(con, Q.URGENTES, tenant=t, pmax=cfg["pmax"])
        return M.resumen_diario(nuevos, pano, urgentes, hoy, agente.para(urgentes), panel_url=panel)

    def armar_semanal() -> dict:
        desde = (dia - timedelta(days=6)).isoformat()
        pano = _filas(con, Q.PANORAMA, tenant=t, hoy=hoy)[0]
        urgentes = _filas(con, Q.URGENTES, tenant=t, pmax=cfg["pmax"])
        mov = _filas(con, Q.MOVIMIENTO, tenant=t, desde=desde)[0]
        return M.ejecutivo_semanal(pano, mov, urgentes, agente.para(urgentes), dia, panel_url=panel)

    con.run("BEGIN")
    try:
        con.run("SELECT set_config('app.tenant_id', :t, true)", t=t)

        def insertar(hallazgo_id: str, motivo: str, clave: str) -> int | None:
            r = con.run(Q.INSERTAR, tenant=t, hallazgo=hallazgo_id, motivo=motivo, canal_clave=cfg["canal_clave"],
                        canal_id=cfg["canal_id"], clave=clave, lease=lease)
            return r[0][0] if r else None          # None = otra ejecucion ya la registro (carrera): se omite

        # 1) Reintentos de corridas anteriores (con lease vencido o fallidas con intentos disponibles).
        entradas: list[dict] = []      # alertas de esta corrida: van juntas en un mensaje (v2.3)
        diferidos: list[dict] = []     # resumenes reintentados: salen despues de las alertas
        reintentos = _filas(con, Q.RECLAMAR_REINTENTOS, tenant=t, lease=lease, max_intentos=cfg["max_intentos"],
                            lease_min=cfg["lease_min"], limite=cfg["max_ind"], incluir_resumen=resumen)
        if reintentos:
            vigentes = {f["hallazgo_id"]: f for f in _filas(
                con, Q.FILAS_POR_HALLAZGO, tenant=t, ids=[r["hallazgo_id"] for r in reintentos])}
            cerrados = [r["id"] for r in reintentos if r["hallazgo_id"] not in vigentes]
            if cerrados:      # el hallazgo ya se cerro: no tiene sentido alertar
                con.run(Q.DESCARTAR, tenant=t, ids=cerrados, motivo="descartada_hallazgo_cerrado",
                        max_intentos=cfg["max_intentos"])
            vivos = [r for r in reintentos if r["hallazgo_id"] in vigentes]
            for r in vivos:                       # alertas reintentadas: entran al mensaje agrupado de esta corrida
                if r["motivo"] != "resumen_diario":
                    motivo = r["motivo"] if r["motivo"] in M.PREFIJO_MOTIVO else "nuevo_hallazgo"
                    entradas.append({"fila": vigentes[r["hallazgo_id"]], "motivo": motivo, "ids": [r["id"]],
                                     "completo": True})
            del_semanal = [r for r in vivos if str(r.get("clave", "")).startswith("resumen_semana:")]
            if del_semanal:                       # el ejecutivo semanal se rehace con los numeros de hoy
                diferidos.append({"ids": [r["id"] for r in del_semanal], **armar_semanal()})
            del_resumen = [r for r in vivos if r["motivo"] == "resumen_diario"
                           and not str(r.get("clave", "")).startswith("resumen_semana:")]
            if del_resumen:                       # un resumen fallido se reintenta como resumen, no como alertas sueltas
                listados = [vigentes[r["hallazgo_id"]] for r in del_resumen
                            if not str(r.get("clave", "")).startswith("resumen_dia:")]   # el ancla del dia no se lista
                diferidos.append({"ids": [r["id"] for r in del_resumen], **armar_resumen(listados)})

        # 2) Reaperturas y alertas inmediatas (media, alta, critica), mas urgentes primero.
        reaperturas = _filas(con, Q.REAPERTURAS, tenant=t)
        alertas = _filas(con, Q.ALERTAS, tenant=t, pmax=cfg["pmax"])
        reabiertos = {f["hallazgo_id"] for f in reaperturas}
        cola = [(f, "reapertura") for f in reaperturas] + \
               [(f, "cambio_prioridad" if f["ya_alertado"] else "nuevo_hallazgo")
                for f in alertas if f["hallazgo_id"] not in reabiertos]
        alertas_por_id = {f["hallazgo_id"]: f for f in alertas}

        individuales = cola[: cfg["max_ind"]]
        resto = cola[cfg["max_ind"]:]
        for fila, motivo in individuales:
            ids = []
            if motivo == "reapertura":
                ids.append(insertar(fila["hallazgo_id"], "reapertura", f"reapertura:{fila['decision_id']}"))
                if fila["hallazgo_id"] in alertas_por_id:      # tambien cubre la alerta pendiente a su prioridad
                    a = alertas_por_id[fila["hallazgo_id"]]
                    ids.append(insertar(a["hallazgo_id"], "cambio_prioridad" if a["ya_alertado"] else "nuevo_hallazgo",
                                        f"alerta:{a['hallazgo_id']}:P{a['prioridad_final']}"))
            else:
                ids.append(insertar(fila["hallazgo_id"], motivo,
                                    f"alerta:{fila['hallazgo_id']}:P{fila['prioridad_final']}"))
            ids = [i for i in ids if i is not None]
            if ids:
                entradas.append({"fila": fila, "motivo": motivo, "ids": ids, "completo": True})

        # 3) Excedente: lineas cortas al final del mismo mensaje; lo que no quepa queda para la siguiente corrida.
        caben = M.lineas_que_caben([f for f, _ in resto])
        consolidar, pendientes = resto[:caben], len(resto) - caben
        for fila, motivo in consolidar:
            clave = (f"reapertura:{fila['decision_id']}" if motivo == "reapertura"
                     else f"alerta:{fila['hallazgo_id']}:P{fila['prioridad_final']}")
            i = insertar(fila["hallazgo_id"], motivo, clave)
            if i is not None:
                entradas.append({"fila": fila, "motivo": motivo, "ids": [i], "completo": False})
        mensajes += M.alertas_agrupadas(entradas, agente.para([e["fila"] for e in entradas]), dia, panel_url=panel)
        mensajes += diferidos

        # 4) Resumen diario de prioridad baja (los nuevos; cada hallazgo aparece en un solo resumen).
        nuevos_baja = _filas(con, Q.RESUMEN_NUEVOS, tenant=t, pmax=cfg["pmax"]) if resumen else []
        caben_baja = M.lineas_que_caben(nuevos_baja)
        incluidos = nuevos_baja[:caben_baja]
        pendientes += len(nuevos_baja) - caben_baja
        ids_res = [i for i in (insertar(f["hallazgo_id"], "resumen_diario", f"resumen:{f['hallazgo_id']}")
                               for f in incluidos) if i is not None]
        if resumen:
            # Resumen TODOS los dias (decision del equipo): un registro por HORA (v2.1: permite un resumen manual
            # en otra hora del mismo dia, p. ej. en la demo), anclado al hallazgo abierto mas urgente
            # (notificaciones exige hallazgo_id). En la misma hora solo se repite si hay P4 nuevos.
            ancla = con.run(Q.ANCLA_RESUMEN, tenant=t)
            if ancla:
                # v2.2: el ejecutivo semanal sale con el PRIMER resumen de cada semana ISO (normalmente el lunes a
                # las 08:00). Si ese resumen falla o el despliegue llega despues, sale en el siguiente resumen.
                a_, s_, _ = dia.isocalendar()
                id_sem = (insertar(ancla[0][0], "resumen_diario", f"resumen_semana:{a_}-W{s_:02d}")
                          if cfg.get("semanal", True) else None)
                if id_sem is not None:
                    mensajes.append({"ids": [id_sem], **armar_semanal()})
                id_dia = insertar(ancla[0][0], "resumen_diario", f"resumen_dia:{momento.strftime('%Y-%m-%dT%H')}")
                if id_dia is not None:
                    ids_res.insert(0, id_dia)
        if ids_res:
            mensajes.append({"ids": ids_res, **armar_resumen(incluidos)})

        agotadas = con.run(Q.AGOTADAS, tenant=t, max_intentos=cfg["max_intentos"])[0][0]
        con.run("COMMIT")
    except Exception:
        con.run("ROLLBACK")
        raise

    return {"total_mensajes": len(mensajes), "mensajes": mensajes, "pendientes_siguiente_corrida": pendientes,
            "notificaciones_agotadas": int(agotadas)}


# ---------------------------------------------------------------- registrar

def validar_resultados(resultados) -> list[dict]:
    if not isinstance(resultados, list) or len(resultados) > 100:
        raise EventoInvalido("resultados: lista de hasta 100 elementos")
    limpios = []
    for i, r in enumerate(resultados):
        if not isinstance(r, dict) or set(r) != {"ids", "ok", "status"}:
            raise EventoInvalido(f"resultados[{i}]: se esperan exactamente ids, ok y status")
        ids = r["ids"]
        if (not isinstance(ids, list) or not 1 <= len(ids) <= 60
                or not all(isinstance(x, int) and not isinstance(x, bool) and x > 0 for x in ids)):
            raise EventoInvalido(f"resultados[{i}].ids: enteros positivos (1 a 60)")
        if not isinstance(r["ok"], bool) or r["status"] not in ESTADOS_ENVIO:
            raise EventoInvalido(f"resultados[{i}]: ok booleano y status del catalogo")
        if r["ok"] != (r["status"] == "sent"):
            raise EventoInvalido(f"resultados[{i}]: ok y status incoherentes")
        limpios.append(r)
    return limpios


def registrar(con, cfg: dict, resultados: list[dict]) -> dict:
    t = cfg["tenant"]
    enviadas = fallidas = 0
    con.run("BEGIN")
    try:
        con.run("SELECT set_config('app.tenant_id', :t, true)", t=t)
        for r in resultados:
            if r["ok"]:
                enviadas += len(con.run(Q.MARCAR_ENVIADAS, tenant=t, ids=r["ids"]))
            else:
                fallidas += len(con.run(Q.MARCAR_FALLIDAS, tenant=t, ids=r["ids"], estado_envio=r["status"]))
        con.run("COMMIT")
    except Exception:
        con.run("ROLLBACK")
        raise
    return {"enviadas": enviadas, "fallidas": fallidas}


# ---------------------------------------------------------------- punto de entrada

def lambda_handler(event, context):
    if not isinstance(event, dict) or event.get("accion") not in ("preparar", "registrar"):
        raise EventoInvalido("accion: 'preparar' o 'registrar'")
    if event["accion"] == "preparar":
        if not set(event) <= {"accion", "resumen"}:
            raise EventoInvalido("preparar acepta solo 'resumen'")
        resumen = event.get("resumen", False)
        if not isinstance(resumen, bool):
            raise EventoInvalido("resumen: booleano")
    if event["accion"] == "registrar":
        if set(event) != {"accion", "resultados"}:
            raise EventoInvalido("registrar acepta solo 'resultados'")
        resultados = validar_resultados(event["resultados"])     # se valida ANTES de conectar
    cfg = leer_config()
    con = conectar(cfg)
    try:
        if event["accion"] == "preparar":
            salida = preparar(con, cfg, resumen=resumen)
            LOG.info("preparar(resumen=%s): mensajes=%d pendientes=%d agotadas=%d", resumen, salida["total_mensajes"],
                     salida["pendientes_siguiente_corrida"], salida["notificaciones_agotadas"])
        else:
            salida = registrar(con, cfg, resultados)
            LOG.info("registrar: enviadas=%d fallidas=%d", salida["enviadas"], salida["fallidas"])
        return salida
    finally:
        con.close()
