"""SQL del notificador (esquema v3 + migracion v3.1). Todas las consultas van dentro de una transaccion con
`app.tenant_id` fijado para RLS; ademas filtran por tenant explicitamente (defensa en profundidad).

Claves de idempotencia (UNIQUE (tenant_id, clave_idempotencia)):
  alerta:<hallazgo_id>:P<n>   alerta inmediata a la prioridad n (1 critica .. 3 media)
  reapertura:<decision_id>     reapertura hecha por el sistema (excepcion vencida, KEV)
  resumen:<hallazgo_id>        inclusion del hallazgo de prioridad baja en un resumen diario

Lease: al reclamar una fila se guarda error = 'en_envio:<epoch>'. Otra ejecucion no la toma hasta que
el lease venza; registrar() solo actualiza filas con lease (no se pueden marcar ids arbitrarios).
"""

COLUMNAS = """t.hallazgo_id::text AS hallazgo_id, t.cve, t.estado, t.activo_codigo, t.dominio_negocio, t.criticidad,
       t.ambiente, t.expuesto_internet, t.vendor, t.producto, t.version, t.prioridad_final, t.puntaje_riesgo,
       t.requiere_revision_humana, t.en_kev, t.epss, t.fecha_limite, t.detectado_en"""

# Alertas inmediatas: abiertos con prioridad <= :pmax, sin alerta previa a esa prioridad o a una mas urgente.
ALERTAS = f"""
SELECT {COLUMNAS},
       EXISTS (SELECT 1 FROM notificaciones n
                WHERE n.tenant_id = t.tenant_id AND n.hallazgo_id = t.hallazgo_id
                  AND n.clave_idempotencia LIKE 'alerta:%') AS ya_alertado
  FROM v_hallazgos_tablero t
 WHERE t.tenant_id = CAST(:tenant AS uuid) AND NOT t.es_cerrado
   AND t.prioridad_final IS NOT NULL AND t.prioridad_final <= :pmax
   AND NOT EXISTS (SELECT 1 FROM notificaciones n
                    WHERE n.tenant_id = t.tenant_id AND n.hallazgo_id = t.hallazgo_id
                      AND n.clave_idempotencia LIKE 'alerta:%'
                      AND right(n.clave_idempotencia, 1)::int <= t.prioridad_final)
 ORDER BY t.prioridad_final, t.fecha_limite NULLS LAST, t.detectado_en, t.hallazgo_id
"""

# Reaperturas por el SISTEMA (usuario_id NULL): la ultima de cada hallazgo, no notificada aun.
REAPERTURAS = f"""
SELECT DISTINCT ON (t.hallazgo_id) {COLUMNAS}, d.id AS decision_id
  FROM v_hallazgos_tablero t
  JOIN decisiones d ON d.tenant_id = t.tenant_id AND d.hallazgo_id = t.hallazgo_id
 WHERE t.tenant_id = CAST(:tenant AS uuid) AND NOT t.es_cerrado
   AND d.estado_nuevo = 'pendiente_aprobacion_dueno' AND d.usuario_id IS NULL
   AND NOT EXISTS (SELECT 1 FROM notificaciones n
                    WHERE n.tenant_id = t.tenant_id AND n.clave_idempotencia = 'reapertura:' || d.id)
 ORDER BY t.hallazgo_id, d.decidido_en DESC, d.id DESC
"""

# Prioridad baja (> :pmax) nunca incluidos en un resumen.
RESUMEN_NUEVOS = f"""
SELECT {COLUMNAS}
  FROM v_hallazgos_tablero t
 WHERE t.tenant_id = CAST(:tenant AS uuid) AND NOT t.es_cerrado
   AND t.prioridad_final IS NOT NULL AND t.prioridad_final > :pmax
   AND NOT EXISTS (SELECT 1 FROM notificaciones n
                    WHERE n.tenant_id = t.tenant_id AND n.clave_idempotencia = 'resumen:' || t.hallazgo_id)
 ORDER BY t.fecha_limite NULLS LAST, t.detectado_en, t.hallazgo_id
"""

ANCLA_RESUMEN = """
SELECT t.hallazgo_id::text FROM v_hallazgos_tablero t
 WHERE t.tenant_id = CAST(:tenant AS uuid) AND NOT t.es_cerrado AND t.prioridad_final IS NOT NULL
 ORDER BY t.prioridad_final, t.fecha_limite NULLS LAST, t.hallazgo_id
 LIMIT 1
"""

# Resumen v2.1: panorama de lo abierto (solo agregados) y lo mas urgente de P1-P3.
PANORAMA = """
SELECT count(*) AS total,
       count(*) FILTER (WHERE t.prioridad_final = 1) AS p1, count(*) FILTER (WHERE t.prioridad_final = 2) AS p2,
       count(*) FILTER (WHERE t.prioridad_final = 3) AS p3, count(*) FILTER (WHERE t.prioridad_final = 4) AS p4,
       count(*) FILTER (WHERE t.prioridad_final IS NULL) AS sin_prioridad,
       count(*) FILTER (WHERE t.en_kev) AS kev,
       count(*) FILTER (WHERE t.fecha_limite < CAST(:hoy AS date)) AS vencidos,
       count(*) FILTER (WHERE t.fecha_limite >= CAST(:hoy AS date)
                          AND t.fecha_limite <= CAST(:hoy AS date) + 2) AS pronto,
       count(DISTINCT t.activo_codigo) AS sistemas, count(DISTINCT t.cve) AS cves,
       count(DISTINCT t.cve) FILTER (WHERE t.en_kev) AS kev_cves,
       count(*) FILTER (WHERE t.estado = 'pendiente_aprobacion_dueno') AS pendientes_dueno
  FROM v_hallazgos_tablero t
 WHERE t.tenant_id = CAST(:tenant AS uuid) AND NOT t.es_cerrado   -- P0.4: los nulos cuentan (sin_prioridad), no se omiten
"""

URGENTES = f"""
SELECT {COLUMNAS} FROM v_hallazgos_tablero t
 WHERE t.tenant_id = CAST(:tenant AS uuid) AND NOT t.es_cerrado
   AND t.prioridad_final IS NOT NULL AND t.prioridad_final <= :pmax
 ORDER BY t.prioridad_final, t.en_kev DESC, t.fecha_limite NULLS LAST, t.hallazgo_id
 LIMIT 40
"""

# Semanal v2.2: movimiento de los ultimos 7 dias. decisiones: solo columnas permitidas (sin justificacion).
MOVIMIENTO = """
WITH d AS (
  SELECT x.hallazgo_id, x.decidido_en, e.es_cerrado,
         lag(e.es_cerrado) OVER (PARTITION BY x.hallazgo_id ORDER BY x.decidido_en, x.id) AS antes_cerrado
    FROM decisiones x JOIN estados_hallazgo e ON e.codigo = x.estado_nuevo
   WHERE x.tenant_id = CAST(:tenant AS uuid))
SELECT (SELECT count(*) FROM hallazgos h WHERE h.tenant_id = CAST(:tenant AS uuid)
          AND h.detectado_en >= CAST(:desde AS date)) AS nuevos,
       count(DISTINCT hallazgo_id) FILTER (WHERE es_cerrado AND NOT coalesce(antes_cerrado, false)
                                             AND decidido_en >= CAST(:desde AS date)) AS cerrados,
       count(DISTINCT hallazgo_id) FILTER (WHERE NOT es_cerrado AND antes_cerrado
                                             AND decidido_en >= CAST(:desde AS date)) AS reabiertos
  FROM d
"""

CONTEOS = """
SELECT t.prioridad_final, count(*) FROM v_hallazgos_tablero t
 WHERE t.tenant_id = CAST(:tenant AS uuid) AND NOT t.es_cerrado AND t.prioridad_final IS NOT NULL
 GROUP BY t.prioridad_final
"""

INSERTAR = """
INSERT INTO notificaciones (tenant_id, hallazgo_id, motivo, canal_clave, slack_canal_id, clave_idempotencia,
                            estado, intentos, error)
VALUES (CAST(:tenant AS uuid), CAST(:hallazgo AS uuid), :motivo, :canal_clave, :canal_id, :clave,
        'pendiente', 1, :lease)
ON CONFLICT (tenant_id, clave_idempotencia) DO NOTHING
RETURNING id
"""

# Reintentos: pendientes o fallidas con intentos disponibles y sin lease vigente.
RECLAMAR_REINTENTOS = """
UPDATE notificaciones n SET intentos = n.intentos + 1, error = :lease
 WHERE n.id IN (
        SELECT x.id FROM notificaciones x
         WHERE x.tenant_id = CAST(:tenant AS uuid)
           AND x.estado IN ('pendiente', 'fallida') AND x.intentos < :max_intentos
           AND (CAST(:incluir_resumen AS boolean) OR x.motivo <> 'resumen_diario')
           AND (CASE WHEN x.error LIKE 'en_envio:%'
                     THEN to_timestamp(substring(x.error FROM 10)::bigint) < now() - make_interval(mins => :lease_min)
                     ELSE TRUE END)
         ORDER BY x.creado_en, x.id
         LIMIT :limite
         FOR UPDATE SKIP LOCKED)
RETURNING n.id, n.hallazgo_id::text AS hallazgo_id, n.motivo, n.clave_idempotencia AS clave
"""

FILAS_POR_HALLAZGO = f"""
SELECT {COLUMNAS} FROM v_hallazgos_tablero t
 WHERE t.tenant_id = CAST(:tenant AS uuid) AND t.hallazgo_id = ANY(CAST(:ids AS uuid[])) AND NOT t.es_cerrado
"""

DESCARTAR = """
UPDATE notificaciones SET estado = 'fallida', error = :motivo, intentos = GREATEST(intentos, :max_intentos)
 WHERE tenant_id = CAST(:tenant AS uuid) AND id = ANY(CAST(:ids AS bigint[])) AND error LIKE 'en_envio:%'
"""

MARCAR_ENVIADAS = """
UPDATE notificaciones SET estado = 'enviada', enviado_en = now(), error = NULL
 WHERE tenant_id = CAST(:tenant AS uuid) AND id = ANY(CAST(:ids AS bigint[])) AND error LIKE 'en_envio:%'
RETURNING id
"""

MARCAR_FALLIDAS = """
UPDATE notificaciones SET estado = 'fallida', error = :estado_envio
 WHERE tenant_id = CAST(:tenant AS uuid) AND id = ANY(CAST(:ids AS bigint[])) AND error LIKE 'en_envio:%'
RETURNING id
"""

AGOTADAS = """
SELECT count(*) FROM notificaciones
 WHERE tenant_id = CAST(:tenant AS uuid) AND estado = 'fallida' AND intentos >= :max_intentos
"""
