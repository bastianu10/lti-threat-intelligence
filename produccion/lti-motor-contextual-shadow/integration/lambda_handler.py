"""Lambda de evaluación contextual EN MODO SOMBRA (adaptador v1.3.3).

A diferencia de lti-filtro-determinista original:
 - no contiene segunda fórmula de riesgo;
 - ninguna escritura en tablas existentes de RDS;
 - fuentes y evidencia no confirmada permanecen como candidatos;
 - contraseñas desde Secrets Manager, TLS comprobado;
 - transacciones PostgreSQL READ ONLY y RLS local;
 - respuesta compacta a Step Functions, payloads completos OPCIONALES en S3;
 - nunca conecta a Bedrock, no remedia ni acepta riesgos.

El evento solo acepta corrida_id y cursor_id; no acepta flags de autorización,
identidades, prompts ni evidencias del agente.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any

from .aws_io import IntegrationError, fetch_secret, connect_pg, fetch_readonly_batch
from .unified_pipeline import evaluate_row
from .contract_v21 import load_verification_policy

log = logging.getLogger("lyft.risk_engine.unified")

SCHEMA_VERSION = "risk-engine-aws-v1.3.3"
PREVIEW_LIMIT = 10  # solo resumen, nunca payload extenso en la respuesta
log.setLevel(logging.INFO)


def _get_env_uuid(name: str) -> str:
    val = os.environ.get(name)
    try:
        return str(uuid.UUID(str(val)))
    except (ValueError, TypeError) as exc:
        raise IntegrationError(f"{name}: UUID requerido") from exc


def _archive_preview(*, bucket: str, run_id: str, cursor: str | None,
                     body: dict, s3_client: Any = None) -> dict:
    """Escribe SOLO salida nueva, inmutable, nunca reusa buckets/raw.

    Requiere OUTPUT_BUCKET explícito y ALLOW_S3_PREVIEW_WRITE=true.
    """
    if s3_client is None:
        import boto3
        s3_client = boto3.client("s3")
    encoded = json.dumps(body, sort_keys=True, ensure_ascii=False, default=str,
                         separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()
    safe_cursor = cursor or "inicio"
    tenant_id = str(uuid.UUID(str(body["tenant_id"])))
    # Mantener ruta de v1.3.2 por compatibilidad con el consumidor actual.
    # Coordinar con Bedrock ANTES de cambiar prefijo o nombre del objeto.
    key = f"risk-engine-shadow/v1.3.2/{tenant_id}/{run_id}/{safe_cursor}-{digest}.json"
    try:
        s3_client.put_object(Bucket=bucket, Key=key, Body=encoded,
                             ContentType="application/json", ServerSideEncryption="AES256",
                             IfNoneMatch="*", Metadata={"sha256": digest, "engine": "v1-3-3"})
    except Exception as exc:
        # Si el mismo contenido ya fue escrito, la ejecución reintentada es idempotente.
        response = getattr(exc, "response", {})
        code = str(response.get("Error", {}).get("Code", "")) if isinstance(response, dict) else ""
        if code not in ("PreconditionFailed", "412"):
            raise
    return {"bucket": bucket, "key": key, "sha256": digest, "bytes": len(encoded)}


def lambda_handler(event: dict | None, context: Any = None) -> dict:
    event = event or {}
    if not isinstance(event, dict):
        raise IntegrationError("evento: se requiere objeto")
    unknown = set(event) - {"corrida_id", "cursor_id"}
    if unknown:
        raise IntegrationError(f"campos del evento no permitidos: {sorted(unknown)}")
    tenant_id = _get_env_uuid("TENANT_ID")
    try:
        run_id = str(uuid.UUID(str(event.get("corrida_id"))))
    except (TypeError, ValueError) as exc:
        raise IntegrationError("corrida_id: UUID obligatorio desde Step Functions") from exc
    cursor = event.get("cursor_id")
    if cursor is not None:
        try:
            cursor = str(uuid.UUID(str(cursor)))
        except (ValueError, TypeError) as exc:
            raise IntegrationError("cursor_id: UUID inválido") from exc
    secret_arn = os.environ.get("DB_SECRET_ARN", "")
    ca = os.environ.get("DB_CA_BUNDLE") or None
    try:
        batch_limit = int(os.environ.get("BATCH_LIMIT", "50"))
    except ValueError as exc:
        raise IntegrationError("BATCH_LIMIT: entero requerido") from exc
    if not 1 <= batch_limit <= 250:
        raise IntegrationError("BATCH_LIMIT: debe estar entre 1 y 250")
    # Esta Lambda se prueba primero en modo sin escrituras; archivar requiere doble opt-in.
    bucket = os.environ.get("OUTPUT_BUCKET", "").strip()
    allow_s3_write = os.environ.get("ALLOW_S3_PREVIEW_WRITE", "false").strip().lower() == "true"
    if allow_s3_write and not bucket:
        raise IntegrationError("OUTPUT_BUCKET requerido cuando ALLOW_S3_PREVIEW_WRITE=true")
    if bucket and bucket in {os.environ.get("RAW_BUCKET"), os.environ.get("CURADA_BUCKET")}:
        raise IntegrationError("OUTPUT_BUCKET debe ser distinto de los buckets Raw/Curada")

    # Configuración de despliegue; NUNCA se acepta del evento ni del agente.
    deps_setting = os.environ.get("DB_READ_DEPENDENCIES", "false").strip().lower()
    if deps_setting not in ("true", "false"):
        raise IntegrationError("DB_READ_DEPENDENCIES: usar true o false")
    include_dependencies = deps_setting == "true"
    history_setting = os.environ.get("DB_READ_HISTORY", "false").strip().lower()
    if history_setting not in ("true", "false"):
        raise IntegrationError("DB_READ_HISTORY: usar true o false")
    include_history = history_setting == "true"
    # Etapa B queda bloqueada hasta que exista aprobación humana autenticada.
    trust_owner_setting = os.environ.get("DB_TRUST_OWNER_DECISIONS", "false").strip().lower()
    if trust_owner_setting not in ("true", "false"):
        raise IntegrationError("DB_TRUST_OWNER_DECISIONS: usar true o false")
    if trust_owner_setting == "true":
        raise IntegrationError("Etapa B no implementada: no activar decisiones del dueño")
    fuentes_no_lectura = []
    if not include_history:
        fuentes_no_lectura.extend(["evaluaciones", "recertificaciones"])
    if not include_dependencies:
        fuentes_no_lectura.append("despliegue_dependencias")

    conn = None
    try:
        secret = fetch_secret(secret_arn)
        conn = connect_pg(secret, ca_bundle=ca)
        run_info, rows = fetch_readonly_batch(conn, tenant_id=tenant_id,
                                             corrida_id=run_id, limit=batch_limit,
                                             cursor_id=cursor, include_dependencies=include_dependencies,
                                             include_history=include_history)
    finally:
        if conn is not None:
            conn.close()

    # Momento de EVALUACION separado del cierre del snapshot.
    # No se puede evaluar una senal posterior usando la fecha de la corrida anterior.
    # Usar el mismo instante de corte PostgreSQL para el snapshot y la evaluación.
    # Evita comparar fechas posteriores al instante que delimita el histórico.
    inicio_motor = run_info.get("inicio_motor")
    if not isinstance(inicio_motor, datetime) or inicio_motor.tzinfo is None or inicio_motor.utcoffset() is None:
        raise IntegrationError("Falta corte temporal autenticable de PostgreSQL")
    assessed_at = inicio_motor.astimezone(timezone.utc).isoformat()
    source_run_finalized_at = run_info["finalizada_en"].astimezone(timezone.utc).isoformat()
    # La consulta usa EPSS vigente, que podria ser posterior al snapshot historico.
    # Registrar la mezcla temporal sin volver a fechar la senal ni declararla ausente.
    epss_posteriores_corrida = sum(
        1 for row in rows
        if row.get("epss_fecha") is not None
        and str(row["epss_fecha"])[:10] > source_run_finalized_at[:10]
    )
    policy_verified, policy_sha = load_verification_policy()
    results: list[dict] = []
    failures: list[dict] = []
    payloads: list[dict] = []
    for row in rows:
        try:
            # No se permite event.verified_context: solamente un backend autenticado
            # podrá incorporar evidencias verificadas en una etapa posterior.
            result = evaluate_row(row, tenant_id=tenant_id, assessed_at=assessed_at,
                                  dependencies_read=include_dependencies,
                                  history_read=include_history)
            results.append(result)
            if result["envio_agente"] is not None:
                payloads.append(result["envio_agente"])
        except (ValueError, TypeError, KeyError) as exc:
            failures.append({"hallazgo_id": str(row.get("hallazgo_id", "?")),
                             "error_tipo": type(exc).__name__,
                             "detalle": str(exc)[:180]})

    next_cursor = str(rows[-1]["hallazgo_id"]) if len(rows) == batch_limit else None
    body = {
        "schema_version": SCHEMA_VERSION,
        # Contrato v2.1: esta política debe viajar en los BYTES del archivo sombra,
        # no solamente en la respuesta compacta de Step Functions.
        "politica_verificacion": {"version": policy_verified["version"], "sha256": policy_sha},
        "inicio_motor": assessed_at,
        "tenant_id": tenant_id,
        "corrida_id": run_id,
        "cursor_id": cursor,
        "next_cursor_id": next_cursor,
        "assessed_at": assessed_at,
        "source_run_finalized_at": source_run_finalized_at,
        "hallazgos_con_epss_posterior_a_corrida": epss_posteriores_corrida,
        "fuentes_no_lectura": fuentes_no_lectura,
        "snapshot": {"s3_clave": run_info["s3_clave"],
                     "s3_sha256": run_info["s3_sha256"]},
        "total_leidos": len(rows),
        "total_evaluados": len(results),
        "total_errores": len(failures),
        "total_agente": len(payloads),
        "errores": failures,
        "evaluaciones": results,
        "payloads_bedrock": payloads,
    }
    archive = None
    if allow_s3_write:
        archive = _archive_preview(bucket=bucket, run_id=run_id, cursor=cursor, body=body)
    log.info("corrida=%s leidos=%d evaluados=%d errores=%d agente=%d archivo=%s",
             run_id, len(rows), len(results), len(failures), len(payloads), bool(archive))
    # El límite de Step Functions aplica al RESULTADO del estado, no al objeto S3.
    # No devolver listas grandes en línea ni repetir datos sensibles en logs.
    return {
        "status": "partial" if failures else "ok",
        "schema_version": SCHEMA_VERSION,
        "corrida_id": run_id, "tenant_id": tenant_id,
        "assessed_at": assessed_at,
        "source_run_finalized_at": source_run_finalized_at,
        "hallazgos_con_epss_posterior_a_corrida": epss_posteriores_corrida,
        "fuentes_no_lectura": fuentes_no_lectura,
        "politica_verificacion": {"version": policy_verified["version"], "sha256": policy_sha},
        "total_leidos": len(rows), "evaluados": len(results), "errores": len(failures),
        "agente_casos": len(payloads),
        "next_cursor_id": next_cursor,
        "archivo_sombra": archive,
        # No exponer al agente lotes con consultas deshabilitadas o parciales.
        "listo_para_agente": (bool(archive) and not failures and bool(results)
                              and not fuentes_no_lectura
                              and all("contexto_agente" in r and "cruce" in r for r in results)),
        "vista_previa": [
            {"hallazgo_id": r["resultado"]["case_id"],
             "estado": r["resultado"]["estado_evaluacion"],
             "aplicabilidad": r["resultado"]["estado_aplicabilidad"],
             "prioridad": r["resultado"]["prioridad_operativa"],
             "tipo_prioridad": r["resultado"]["prioridad_tipo"]}
            for r in results[:PREVIEW_LIMIT]
        ],
        "errores_resumen": failures[:5],
        "solo_lectura_rds": True,
    }
