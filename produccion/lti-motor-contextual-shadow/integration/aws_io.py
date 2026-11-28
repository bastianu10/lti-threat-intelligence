"""Adapter AWS de lectura para PostgreSQL v3. NO se invoca al importar.

- Secrets Manager para credenciales, sin contraseñas en argv.
- TLS verificado: SSLContext real, check_hostname y CA.
- Transacción READ ONLY y tenant local a la transacción (RLS).
- Sin INSERT, UPDATE, DELETE ni DDL.

Los permisos reales deben validarse con un rol SQL dedicado y políticas RLS.
"""
from __future__ import annotations

import json
import os
import ssl
import uuid
from datetime import datetime
from typing import Any
from .sql_query import candidate_sql, RUN_SQL, ENGINE_START_SQL, TENANT_CONTEXT_SQL


class IntegrationError(RuntimeError):
    pass


def verified_tls_context(ca_bundle: str | None = None) -> ssl.SSLContext:
    """El valor booleano True de pg8000 NO demuestra TLS verificado."""
    if ca_bundle and not os.path.isfile(ca_bundle):
        raise IntegrationError("DB_CA_BUNDLE: no existe el certificado configurado")
    context = ssl.create_default_context(cafile=ca_bundle)
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    return context


def fetch_secret(secret_arn: str, *, secrets_client: Any = None) -> dict:
    if not secret_arn or not isinstance(secret_arn, str):
        raise IntegrationError("DB_SECRET_ARN es obligatorio")
    if secrets_client is None:
        import boto3
        secrets_client = boto3.client("secretsmanager")
    value = secrets_client.get_secret_value(SecretId=secret_arn)
    try:
        data = json.loads(value["SecretString"])
    except (KeyError, ValueError, TypeError) as exc:
        raise IntegrationError("Secreto de RDS ausente o inválido") from exc
    needed = ("host", "username", "password")
    if not isinstance(data, dict) or any(not isinstance(data.get(k), str) or not data[k].strip() for k in needed):
        raise IntegrationError("Secreto de RDS carece de campos válidos")
    if not (data.get("dbname") or data.get("database")):
        raise IntegrationError("Secreto de RDS requiere dbname o database")
    return data


def connect_pg(secret: dict, *, ca_bundle: str | None = None, pg_module: Any = None):
    if pg_module is None:
        import pg8000.native as pg_module
    return pg_module.Connection(
        host=secret["host"],
        port=int(secret.get("port", 5432)),
        database=secret.get("dbname") or secret["database"],
        user=secret["username"],
        password=secret["password"],
        ssl_context=verified_tls_context(ca_bundle),
        timeout=10,
    )


def _uuid(value: str | None, name: str) -> str:
    try:
        return str(uuid.UUID(str(value)))
    except (TypeError, ValueError, AttributeError) as exc:
        raise IntegrationError(f"{name}: UUID inválido") from exc


def _names(columns: Any) -> list[str]:
    """pg8000.native expone conn.columns como metadatos dict, no siempre tuplas."""
    if not isinstance(columns, (list, tuple)):
        raise IntegrationError("La consulta no devolvió metadatos de columnas")
    names = []
    for col in columns:
        name = col.get("name") if isinstance(col, dict) else col[0] if isinstance(col, (list, tuple)) and col else None
        if not isinstance(name, str) or not name:
            raise IntegrationError("Metadatos de pg8000 no reconocidos")
        names.append(name)
    if len(set(names)) != len(names):
        raise IntegrationError("Columnas duplicadas en consulta SQL")
    return names


def _dict_rows(conn: Any, raw: list) -> list[dict]:
    names = _names(conn.columns)
    output = []
    for r in raw:
        if len(r) != len(names):
            raise IntegrationError("Número de columnas inconsistente")
        output.append(dict(zip(names, r)))
    return output


def fetch_readonly_batch(conn: Any, *, tenant_id: str, corrida_id: str,
                         limit: int = 50, cursor_id: str | None = None,
                         include_dependencies: bool = False,
                         include_history: bool = False) -> tuple[dict, list[dict]]:
    """Consulta RDS; cierra la transacción con ROLLBACK para garantizar cero escrituras."""
    tid = _uuid(tenant_id, "tenant_id")
    rid = _uuid(corrida_id, "corrida_id")
    cursor = _uuid(cursor_id, "cursor_id") if cursor_id is not None else None
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 250:
        raise IntegrationError("limit: debe estar entre 1 y 250")
    if not isinstance(include_dependencies, bool):
        raise IntegrationError("include_dependencies: booleano requerido")
    if not isinstance(include_history, bool):
        raise IntegrationError("include_history: booleano requerido")
    sql = candidate_sql(include_dependencies=include_dependencies,
                        include_history=include_history)
    in_transaction = False
    try:
        conn.run("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        in_transaction = True
        # Tercero argumento true: LOCAL a esta transacción; jamás tenant del agente.
        conn.run("SELECT set_config('app.tenant_id', :tenant, true)", tenant=tid)
        actual = _dict_rows(conn, conn.run(TENANT_CONTEXT_SQL))
        if len(actual) != 1 or actual[0].get('tenant_ctx') != tid:
            raise IntegrationError('RLS: tenant_actual() no coincide con TENANT_ID autorizado')
        start = _dict_rows(conn, conn.run(ENGINE_START_SQL))
        if len(start) != 1 or not isinstance(start[0].get("inicio_motor"), datetime):
            raise IntegrationError("No se obtuvo el corte temporal del motor desde PostgreSQL")
        inicio_motor = start[0]["inicio_motor"]
        if inicio_motor.tzinfo is None or inicio_motor.utcoffset() is None:
            raise IntegrationError("El corte temporal del motor carece de zona horaria")
        cr = _dict_rows(conn, conn.run(RUN_SQL, corrida_id=rid))
        if len(cr) != 1:
            raise IntegrationError("corrida_id inexistente, incompleta o sin éxito")
        info = dict(cr[0])
        info["inicio_motor"] = inicio_motor
        if not isinstance(info.get("finalizada_en"), datetime) or info["finalizada_en"].tzinfo is None:
            raise IntegrationError("La corrida no ofrece una fecha de cierre autenticable")
        params = dict(tenant_id=tid, corrida_id=rid, cursor_id=cursor, limit=limit)
        if include_history:
            params["inicio_motor"] = inicio_motor
        raw = conn.run(sql, **params)
        rows = _dict_rows(conn, raw)
        # El esquema contiene RLS, pero también comprobamos el tenant explícitamente.
        for row in rows:
            if str(row.get("tenant_id")) != tid:
                raise IntegrationError("RLS / tenant: la consulta devolvió un registro de otra organización")
            row["tenant_id"] = tid
        return info, rows
    finally:
        if in_transaction:
            try:
                conn.run("ROLLBACK")
            except Exception:
                # Si hubo una desconexión, la transacción se aborta con la sesión.
                pass
