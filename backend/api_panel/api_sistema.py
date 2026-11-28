"""
API de sistema del panel (Lambda FUERA de la red de la base: habla con la API de AWS, no con RDS).

  GET  /api/sistema/ejecuciones   ultimas ejecuciones del flujo (Step Functions)
  GET  /api/sistema/salud         integracion REAL de las ultimas ejecuciones (no solo SUCCEEDED): motor, agente, avisos
  GET  /api/sistema/configuracion frecuencias de las fuentes, CMDB y alertas
  PUT  /api/sistema/configuracion guarda y APLICA: reglas de EventBridge y temporizador del CMDB   (solo grupo admin)
  POST /api/sistema/probar-slack  manda un mensaje de prueba a Slack (solo grupo admin)
  POST /api/sistema/ejecutar      inicia el flujo ahora: {"fuente": "nvd" | "epss" | "osv" | "todas"} (solo grupo admin)
  GET  /api/sistema/usuarios      lista (solo lectura) los usuarios del panel y sus grupos          (solo grupo admin)

Las altas, cambios de grupo y bajas de usuarios NO se hacen aqui: las realiza un administrador por el
procedimiento documentado (queda en CloudTrail). Por eso esta Lambda solo tiene permisos de LECTURA sobre
el pool de Cognito.

La configuracion vive en un parametro de SSM (/lti/configuracion). Cada fuente tiene su regla de EventBridge; la regla
inicia el mismo flujo con una bandera que dice que fuente descargar.
"""
import datetime
import json
import os
import re

import boto3

ssm, ev, sf = boto3.client("ssm"), boto3.client("events"), boto3.client("stepfunctions")
lam = boto3.client("lambda")
cog = boto3.client("cognito-idp")
USER_POOL_ID = os.environ.get("USER_POOL_ID", "")
SLACK_ARN = os.environ.get("SLACK_ARN", "")
PARAM = os.environ["PARAM_CONFIG"]
FLUJO = os.environ["FLUJO_ARN"]
CMDB_ID = os.environ["CMDB_ID"]
REGLAS = {"nvd": os.environ["REGLA_NVD"], "epss": os.environ["REGLA_EPSS"], "osv": os.environ["REGLA_OSV"]}
REGLA_RESUMEN = os.environ["REGLA_RESUMEN"]
DOC_CMDB = os.environ.get("DOC_CMDB", "lti-cmdb-frecuencia")
MINUTO = {"nvd": 0, "epss": 15, "osv": 30}       # escalonado: las tres fuentes no arrancan el flujo al mismo minuto
FREQS = ("1h", "6h", "12h", "24h", "7d")
DOWS = ("MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN")

DEFECTO = {
    "feeds": {k: {"freq": "24h", "hora": 12, "dow": "MON", "pausado": False} for k in REGLAS},
    "cmdb": {"intervalo": 6},
    "alertas": {"slack": True, "canal": "#lti-alertas", "minPrio": "baja", "epss": 0.5, "soloKev": False,
                "resumen": True, "hora": 9},
}


def _resp(codigo, cuerpo):
    return {"statusCode": codigo, "headers": {"content-type": "application/json", "cache-control": "no-store"},
            "body": json.dumps(cuerpo, default=str)}


def _es_admin(event):
    claims = (((event.get("requestContext") or {}).get("authorizer") or {}).get("jwt") or {}).get("claims") or {}
    return "admin" in re.findall(r"[A-Za-z0-9_-]+", str(claims.get("cognito:groups", "")))


def leer_config():
    try:
        guardada = json.loads(ssm.get_parameter(Name=PARAM)["Parameter"]["Value"])
    except ssm.exceptions.ParameterNotFound:
        guardada = {}
    cfg = json.loads(json.dumps(DEFECTO))
    for k in ("feeds", "cmdb", "alertas"):
        if isinstance(guardada.get(k), dict):
            for sub, val in guardada[k].items():
                if k == "feeds" and isinstance(val, dict) and sub in cfg["feeds"]:
                    cfg["feeds"][sub].update(val)
                elif k != "feeds":
                    cfg[k][sub] = val
    return cfg


def _entero(v, permitidos=None, minimo=None, maximo=None):
    """Entero estricto: rechaza bool (True == 1 en Python) y float (1.0 == 1)."""
    if type(v) is not int:
        return False
    if permitidos is not None and v not in permitidos:
        return False
    return (minimo is None or v >= minimo) and (maximo is None or v <= maximo)


def validar(c):
    """Devuelve la configuracion limpia o lanza ValueError con un mensaje para la persona."""
    out = json.loads(json.dumps(DEFECTO))
    for k in REGLAS:
        f = (c.get("feeds") or {}).get(k) or {}
        if f.get("freq") not in FREQS:
            raise ValueError(f"Frecuencia no valida en {k}")
        hora = f.get("hora", 12)
        if not _entero(hora, minimo=0, maximo=23):
            raise ValueError(f"Hora no valida en {k}")
        if f.get("dow", "MON") not in DOWS:
            raise ValueError(f"Dia no valido en {k}")
        out["feeds"][k] = {"freq": f["freq"], "hora": hora, "dow": f.get("dow", "MON"), "pausado": bool(f.get("pausado"))}
    iv = (c.get("cmdb") or {}).get("intervalo")
    if not _entero(iv, permitidos=(1, 3, 6, 12, 24)):
        raise ValueError("Intervalo del CMDB no valido")
    out["cmdb"] = {"intervalo": iv}
    a = c.get("alertas") or {}
    if not re.fullmatch(r"#[a-z0-9._-]{1,79}", str(a.get("canal", ""))):
        raise ValueError("El canal de Slack debe verse asi: #nombre-del-canal")
    if a.get("minPrio") not in ("critica", "alta", "media", "baja"):
        raise ValueError("Prioridad minima no valida")
    ep = a.get("epss")
    if not isinstance(ep, (int, float)) or isinstance(ep, bool) or not 0 <= ep <= 1:
        raise ValueError("EPSS minimo debe estar entre 0 y 1")
    hr = a.get("hora", 9)
    if not _entero(hr, minimo=0, maximo=23):
        raise ValueError("Hora del resumen no valida")
    out["alertas"] = {"slack": bool(a.get("slack")), "canal": a["canal"], "minPrio": a["minPrio"], "epss": float(ep),
                      "soloKev": bool(a.get("soloKev")), "resumen": bool(a.get("resumen")), "hora": hr}
    return out


def expresion(clave, f):
    m = MINUTO[clave]
    return {"1h": "rate(1 hour)", "6h": "rate(6 hours)", "12h": "rate(12 hours)",
            "24h": f"cron({m} {f['hora']} * * ? *)",
            "7d": f"cron({m} {f['hora']} ? * {f['dow']} *)"}[f["freq"]]


def aplicar(nueva, anterior):
    """Cambia las reglas y el temporizador. Devuelve que se aplico y que fallo, sin romper lo guardado."""
    res = {}
    for k, nombre in REGLAS.items():
        f = nueva["feeds"][k]
        try:
            ev.put_rule(Name=nombre, ScheduleExpression=expresion(k, f),
                        State="DISABLED" if f["pausado"] else "ENABLED",
                        Description=f"Fuente {k}: lo administra el panel (Configuracion)")
            res[k] = "aplicado"
        except Exception as e:
            print("ERROR regla", k, repr(e))
            res[k] = "error"
    try:
        al = nueva["alertas"]
        ev.put_rule(Name=REGLA_RESUMEN, ScheduleExpression=f"cron(0 {al['hora']} * * ? *)",
                    State="ENABLED" if al["resumen"] and al["slack"] else "DISABLED",
                    Description="Resumen diario a Slack: lo administra el panel (Configuracion)")
        res["resumen"] = "aplicado"
    except Exception as e:
        print("ERROR regla resumen", repr(e))
        res["resumen"] = "error"
    if nueva["cmdb"]["intervalo"] != anterior["cmdb"]["intervalo"]:
        h = nueva["cmdb"]["intervalo"]
        try:
            # Documento SSM propio: el comando es fijo y "intervalo" solo admite 1, 3, 6, 12 o 24 (lo valida SSM).
            # El rol ya no puede usar AWS-RunShellScript: aunque esta Lambda se comprometiera, no podria ejecutar
            # comandos arbitrarios en el CMDB.
            ssm.send_command(InstanceIds=[CMDB_ID], DocumentName=DOC_CMDB, Comment="Frecuencia del CMDB",
                             Parameters={"intervalo": [str(h)]})
            res["cmdb"] = "aplicado"
        except Exception as e:
            print("ERROR cmdb", repr(e))
            res["cmdb"] = "error"
    return res


def ejecuciones():
    items = []
    for x in sf.list_executions(stateMachineArn=FLUJO, maxResults=10)["executions"]:
        it = {"nombre": x["name"], "estado": x["status"], "inicio": x["startDate"],
              "fin": x.get("stopDate")}
        if x["status"] in ("FAILED", "TIMED_OUT", "ABORTED") and len(items) < 5:
            try:
                d = sf.describe_execution(executionArn=x["executionArn"])
                it["motivo"] = (d.get("error") or d.get("cause") or "")[:140]
            except Exception:
                pass
        items.append(it)
    return {"items": items}


SALUD_MAX = 12
ESTADOS_AGENTE_OK = ("asesorado", "reutilizado")


def _resumen_ejecucion(estado, salida, error):
    """Veredicto de INTEGRACION de una ejecucion a partir de su salida (no del estado de Step Functions):
    'fallida' si la ejecucion fallo; 'parcial' si termino pero el motor tuvo errores, el agente no estuvo disponible,
    algun caso quedo sin asesoria, o algun aviso no se entrego; 'completa' si todo lo esperado ocurrio."""
    o = salida if isinstance(salida, dict) else {}
    motivos = []
    es_resumen = o.get("resumen") is True
    m = o.get("motor_result") if isinstance(o.get("motor_result"), dict) else None
    motor = None
    if m is not None:
        motor = {"evaluados": m.get("evaluados") if isinstance(m.get("evaluados"), int) else None,
                 "errores": m.get("errores") if isinstance(m.get("errores"), int) else None,
                 "estado": m.get("status") if isinstance(m.get("status"), str) else None}
        if motor["errores"]:
            motivos.append(f"motor con {motor['errores']} errores")
    agente = None
    lista = o.get("agente_lista") if isinstance(o.get("agente_lista"), dict) else None
    if lista is not None or o.get("agente_advertencia") or o.get("agente_error"):
        res = [x for x in (o.get("agente_resultados") or []) if isinstance(x, dict)]
        cuenta = {}
        for x in res:
            e = x.get("estado") if isinstance(x.get("estado"), str) and re.match(r"^[a-z_]{2,30}$", x["estado"]) else "otro"
            cuenta[e] = cuenta.get(e, 0) + 1
        agente = {"casos": (lista or {}).get("total") if isinstance((lista or {}).get("total"), int) else None,
                  "omitidos": (lista or {}).get("omitidos") if isinstance((lista or {}).get("omitidos"), int) else None,
                  "por_estado": cuenta, "disponible": not (o.get("agente_advertencia") or o.get("agente_error"))}
        if not agente["disponible"]:
            motivos.append("agente no disponible (se conservo la evaluacion determinista)")
        sin = sum(n for e, n in cuenta.items() if e not in ESTADOS_AGENTE_OK)
        if sin:
            motivos.append(f"{sin} caso(s) sin asesoria valida")
        if agente["casos"] is not None and res and len(res) != agente["casos"]:
            motivos.append(f"el agente devolvio {len(res)} de {agente['casos']} casos")
    reg = (o.get("registro") or {}).get("registro") if isinstance(o.get("registro"), dict) else None
    lote = (o.get("notif") or {}).get("lote") if isinstance(o.get("notif"), dict) else None
    avisos = None
    if isinstance(lote, dict) or isinstance(reg, dict):
        avisos = {"mensajes": (lote or {}).get("total_mensajes"),
                  "enviadas": (reg or {}).get("enviadas"), "fallidas": (reg or {}).get("fallidas")}
        if isinstance(avisos["fallidas"], int) and avisos["fallidas"] > 0:
            motivos.append(f"{avisos['fallidas']} aviso(s) sin entregar")
    if estado != "SUCCEEDED":
        integracion = "en_curso" if estado == "RUNNING" else "fallida"
        if error:
            motivos.insert(0, error[:160])
    else:
        integracion = "parcial" if motivos else "completa"
    return {"tipo": "resumen" if es_resumen else "fuentes", "integracion": integracion, "motivos": motivos,
            "motor": motor, "agente": agente, "avisos": avisos}


def salud():
    """S: ultimas ejecuciones con su veredicto de integracion. Solo lectura (ListExecutions + DescribeExecution)."""
    items = []
    for x in sf.list_executions(stateMachineArn=FLUJO, maxResults=SALUD_MAX)["executions"]:
        it = {"nombre": x["name"], "estado": x["status"], "inicio": x["startDate"], "fin": x.get("stopDate")}
        try:
            d = sf.describe_execution(executionArn=x["executionArn"])
            salida = json.loads(d["output"]) if d.get("output") else None
            it.update(_resumen_ejecucion(x["status"], salida, (d.get("error") or "") + (": " + d["cause"] if d.get("cause") else "")))
        except Exception as e:
            print("salud: no se pudo leer la ejecucion", type(e).__name__)
            it.update({"integracion": "desconocida", "motivos": ["no se pudo leer el detalle de la ejecucion"]})
        items.append(it)
    return {"items": items, "nota": "SUCCEEDED solo indica que la maquina termino; 'integracion' revisa motor, agente y avisos."}


def ejecutar(cuerpo):
    f = cuerpo.get("fuente", "todas")
    if f not in ("nvd", "epss", "osv", "todas"):
        raise ValueError("Fuente no valida")
    entrada = {"nvd": True, "epss": True, "osv": True} if f == "todas" else {k: (k == f) for k in REGLAS}
    entrada["resumen"] = False
    r = sf.start_execution(stateMachineArn=FLUJO, input=json.dumps(entrada))
    return {"iniciada": r["startDate"], "fuente": f}


def usuarios():
    """Lista de solo lectura de los usuarios del panel con sus grupos. Usa solo APIs de lectura de Cognito
    (list_groups, list_users_in_group, list_users). Las escrituras no se hacen desde el panel."""
    if not USER_POOL_ID:
        raise ValueError("No hay un grupo de usuarios configurado")

    def _paginar(fn, clave_tok, clave_lista, **kw):
        tok = None
        while True:
            if tok:
                kw[clave_tok] = tok
            r = fn(UserPoolId=USER_POOL_ID, Limit=60, **kw)
            for x in r.get(clave_lista, []):
                yield x
            tok = r.get(clave_tok)
            if not tok:
                break

    # grupos reales del pool (no se asumen nombres fijos)
    grupos = [g["GroupName"] for g in _paginar(cog.list_groups, "NextToken", "Groups")]
    # usuario -> grupos a los que pertenece
    grupos_de = {}
    for g in grupos:
        for u in _paginar(cog.list_users_in_group, "NextToken", "Users", GroupName=g):
            grupos_de.setdefault(u["Username"], []).append(g)

    items = []
    for u in _paginar(cog.list_users, "PaginationToken", "Users"):
        attrs = {a["Name"]: a["Value"] for a in u.get("Attributes", [])}
        items.append({
            "username": u["Username"],
            "correo": attrs.get("email", u["Username"]),
            "grupos": grupos_de.get(u["Username"], []),
            "habilitado": u.get("Enabled", True),
            "estado": u.get("UserStatus", ""),
            # MFAOptions es lo unico que trae list_users; el MFA por app (TOTP) no aparece aqui -> se informa como desconocido
            "mfa": bool(u.get("MFAOptions")),
            "creado": u.get("UserCreateDate"),
        })
    items.sort(key=lambda x: x["correo"])
    return {"items": items}


def probar_slack():
    if not SLACK_ARN:
        raise ValueError("No hay una Lambda de Slack configurada")
    # Contrato del emisor v2 (lti-notificador-slack): {"mensajes": [...]} -> {"resultados": [...]}.
    # "ids" solo se devuelve en el resultado; el emisor no toca la base.
    r = lam.invoke(FunctionName=SLACK_ARN, Payload=json.dumps({"mensajes": [{
        "ids": [1], "title": "Prueba desde el panel de Threat Intelligence",
        "body": "Si ves este mensaje, la conexion con Slack funciona."}]}).encode())
    if r.get("FunctionError"):
        return {"ok": False, "estado": "error_del_emisor"}
    cuerpo = json.loads(r["Payload"].read() or b"{}")
    res = (cuerpo.get("resultados") or [{}])[0]
    return {"ok": res.get("status") == "sent", "estado": res.get("status", "desconocido")}


def handler(event, context):
    if event.get("accion") == "alertas":                 # lo llama Step Functions para leer los umbrales
        return leer_config()["alertas"]
    try:
        ruta = (event.get("rawPath") or "").split("/api/sistema/", 1)[-1].strip("/")
        metodo = (event.get("requestContext", {}).get("http", {}).get("method") or "GET").upper()
        if ruta == "ejecuciones" and metodo == "GET":
            return _resp(200, ejecuciones())
        if ruta == "salud" and metodo == "GET":
            return _resp(200, salud())
        if ruta == "configuracion" and metodo == "GET":
            return _resp(200, leer_config())
        if ruta == "usuarios" and metodo == "GET":        # lectura, pero solo para admin
            if not _es_admin(event):
                return _resp(403, {"error": "Esta seccion es solo para administradores"})
            return _resp(200, usuarios())
        if metodo in ("PUT", "POST") and not _es_admin(event):
            return _resp(403, {"error": "Esta accion es solo para administradores"})
        cuerpo = json.loads(event.get("body") or "{}")
        if ruta == "configuracion" and metodo == "PUT":
            nueva, anterior = validar(cuerpo), leer_config()
            ssm.put_parameter(Name=PARAM, Value=json.dumps(nueva), Type="String", Overwrite=True)
            return _resp(200, {"configuracion": nueva, "aplicado": aplicar(nueva, anterior)})
        if ruta == "probar-slack" and metodo == "POST":
            return _resp(200, probar_slack())
        if ruta == "ejecutar" and metodo == "POST":
            return _resp(200, ejecutar(cuerpo))
        return _resp(404, {"error": "ruta desconocida"})
    except ValueError as e:
        return _resp(400, {"error": str(e)})
    except Exception as e:
        print("ERROR", repr(e))
        return _resp(500, {"error": "No se pudo completar la accion"})
