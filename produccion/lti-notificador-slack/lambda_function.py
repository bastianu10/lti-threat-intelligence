"""lti-notificador-slack — Lambda FUERA de la VPC: unico componente que conoce el webhook de Slack.

Minimo privilegio: no tiene acceso a RDS; su rol IAM solo puede leer UN secreto. Recibe mensajes ya
construidos, los VUELVE a validar (defensa en profundidad), los publica en orden y devuelve un resultado
por mensaje para que lti-notificador-rds lo registre.

Evento:   {"mensajes": [{"ids": [int, ...], "title": str, "body": str}, ...]}      (maximo 30)
Salida:   {"resultados": [{"ids": [...], "ok": bool, "status": str}, ...]}           (mismo orden)

status: sent | invalid_input | configuration_error | rate_limited | slack_rejected | delivery_unknown | no_intentado

Garantias:
  * el webhook se lee de Secrets Manager (SLACK_WEBHOOK_SECRET_ARN); solo se usa su PATH contra un host fijo,
    sin redirecciones: el mensaje no puede terminar en otro servidor;
  * bloques plain_text, mrkdwn desactivado, sin vista previa de enlaces, texto de respaldo escapado:
    un "<!channel>" o un enlace dentro de un dato no se interpreta;
  * ritmo de 1 mensaje por segundo (limite de los webhooks) y respeto de Retry-After;
  * nunca registra en logs el contenido ni la URL.
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
from contextlib import closing
from functools import cache
from html import escape
from http import HTTPStatus
from http.client import HTTPException, HTTPSConnection

from texto_seguro import es_seguro

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

SLACK_HOST = "hooks.slack.com"
WEBHOOK_URL = re.compile(r"https://hooks\.slack\.com(/services/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+)")
MAX_MENSAJES = 30
PAUSA_S = 1.1                  # webhooks: ~1 mensaje por segundo
RETRY_AFTER_MAX_S = 5
RESERVA_MS = 4000              # tiempo que se deja libre antes del timeout de la Lambda


@cache
def _secrets():
    import boto3
    from botocore.config import Config
    return boto3.client("secretsmanager", config=Config(connect_timeout=2, read_timeout=2,
                                                        retries={"total_max_attempts": 2}))


def cargar_webhook_path() -> str | None:
    arn = os.environ.get("SLACK_WEBHOOK_SECRET_ARN", "").strip()
    if not arn:
        LOG.warning("configuracion: falta SLACK_WEBHOOK_SECRET_ARN")
        return None
    try:
        valor = (_secrets().get_secret_value(SecretId=arn).get("SecretString") or "").strip()
    except Exception as exc:   # noqa: BLE001 — se reporta el tipo, nunca el contenido
        LOG.warning("Secrets Manager: no se pudo leer el secreto (%s)", type(exc).__name__)
        return None
    m = WEBHOOK_URL.fullmatch(valor)
    if m is None:
        LOG.warning("configuracion: el secreto no tiene formato de Incoming Webhook (guardar solo la URL)")
        return None
    return m.group(1)


def _validar_evento(event) -> list:
    if not isinstance(event, dict) or set(event) != {"mensajes"}:
        raise ValueError("evento: se espera exactamente {'mensajes': [...]}")
    mensajes = event["mensajes"]
    if not isinstance(mensajes, list) or len(mensajes) > MAX_MENSAJES:
        raise ValueError(f"mensajes: lista de hasta {MAX_MENSAJES}")
    return mensajes


def _ids_validos(m) -> list | None:
    ids = m.get("ids") if isinstance(m, dict) else None
    if (isinstance(ids, list) and 1 <= len(ids) <= 60
            and all(isinstance(x, int) and not isinstance(x, bool) and x > 0 for x in ids)):
        return ids
    return None


def _payload(titulo: str, cuerpo: str) -> bytes:
    return json.dumps({
        "text": escape(f"{titulo}\n{cuerpo}", quote=False),
        "mrkdwn": False, "unfurl_links": False, "unfurl_media": False,
        "blocks": [{"type": "header", "text": {"type": "plain_text", "text": titulo, "emoji": False}},
                   {"type": "section", "text": {"type": "plain_text", "text": cuerpo, "emoji": False}}],
    }, ensure_ascii=False).encode("utf-8")


def _publicar(path: str, cuerpo: bytes, conexion=HTTPSConnection) -> tuple[str, int]:
    """Una sola solicitud POST, sin redirecciones. Devuelve (status, retry_after_s)."""
    try:
        with closing(conexion(SLACK_HOST, timeout=5)) as c:
            c.request("POST", path, body=cuerpo, headers={"Content-Type": "application/json"})
            with c.getresponse() as r:
                if r.status == HTTPStatus.OK and r.read(1024).strip() == b"ok":
                    return "sent", 0
                if r.status == HTTPStatus.TOO_MANY_REQUESTS:
                    try:
                        espera = int(r.getheader("Retry-After", "1"))
                    except ValueError:
                        espera = 1
                    return "rate_limited", max(1, espera)
                if 300 <= r.status < 500:
                    return "slack_rejected", 0
                return "delivery_unknown", 0
    except (OSError, HTTPException):
        return "delivery_unknown", 0


def enviar(mensajes: list, *, path: str | None, tiempo_restante_ms=lambda: 10 ** 9,
           conexion=HTTPSConnection, dormir=time.sleep) -> list[dict]:
    lista_ids = [_ids_validos(m) for m in mensajes]
    if any(ids is None for ids in lista_ids):   # se valida TODO el lote antes de publicar el primero:
        raise ValueError("cada mensaje requiere ids: enteros positivos (1 a 60)")  # nunca falla a medio envio
    resultados = []
    ultimo = 0.0
    detener = False
    for m, ids in zip(mensajes, lista_ids):
        res = {"ids": ids, "ok": False, "status": "no_intentado"}
        resultados.append(res)
        if detener:
            continue
        if path is None:
            res["status"] = "configuration_error"
            continue
        seguro, _ = es_seguro(m.get("title"), m.get("body"))
        if not seguro or set(m) != {"ids", "title", "body"}:
            res["status"] = "invalid_input"
            continue
        if tiempo_restante_ms() < RESERVA_MS:
            detener = True
            continue
        espera = PAUSA_S - (time.monotonic() - ultimo)
        if espera > 0:
            dormir(espera)
        cuerpo = _payload(m["title"].strip(), m["body"].strip())
        status, retry = _publicar(path, cuerpo, conexion)
        if status == "rate_limited" and retry <= RETRY_AFTER_MAX_S and tiempo_restante_ms() > RESERVA_MS + retry * 1000:
            dormir(retry)
            status, retry = _publicar(path, cuerpo, conexion)
        ultimo = time.monotonic()
        res.update(ok=status == "sent", status=status)
        if status == "rate_limited":
            detener = True          # el resto queda "no_intentado" y se reintenta en la siguiente corrida
    return resultados


def lambda_handler(event, context):
    mensajes = _validar_evento(event)
    path = cargar_webhook_path() if mensajes else None
    restante = (lambda: context.get_remaining_time_in_millis()) if context is not None else (lambda: 10 ** 9)
    resultados = enviar(mensajes, path=path, tiempo_restante_ms=restante)
    conteo = {}
    for r in resultados:
        conteo[r["status"]] = conteo.get(r["status"], 0) + 1
    LOG.info("emisor: %s", json.dumps(conteo, sort_keys=True))
    return {"resultados": resultados}
