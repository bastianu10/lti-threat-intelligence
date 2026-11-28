"""PostgreSQL v3: SQL estático, parametrizado, únicamente SELECT.

El histórico, recertificaciones y dependencias son opt-in por configuración.
Ausencia de permiso NO se traduce en una lista vacía: un error de SELECT aborta
la corrida y la configuración deshabilitada produce NULL / no_consultable.
Ejecutar SIEMPRE en transacción READ ONLY con app.tenant_id local y RLS.
"""

ENGINE_START_SQL = "SELECT transaction_timestamp() AS inicio_motor"
# Validación positiva de la identidad RLS, para no confundir un tenant no
# configurado con cero filas. app.tenant_id se establece SET LOCAL antes.
TENANT_CONTEXT_SQL = "SELECT tenant_actual()::text AS tenant_ctx"

RUN_SQL = """
SELECT id::text AS corrida_id, s3_clave, s3_sha256, finalizada_en
FROM public.corridas
WHERE id = CAST(:corrida_id AS uuid)
  AND resultado = 'exito' AND finalizada_en IS NOT NULL
"""

# La relación correcta es consumidor (dep.despliegue_id) → proveedor
# (dep.depende_de_id). Consultamos dependientes DIRECTOS del recurso estudiado;
# no declaramos automáticamente que la vulnerabilidad afecte a sus consumidores.
_DEPENDENCIAS_SELECT = """
  COALESCE((
      SELECT jsonb_agg(jsonb_build_object(
          'activo_codigo', dependent.codigo,
          'criticidad', dependent.criticidad,
          'ambiente', dependent_d.ambiente,
          'tipo_dependencia', dep.tipo)
          ORDER BY dependent.codigo, dep.tipo, dependent_d.id)
      FROM public.despliegue_dependencias dep
      JOIN public.despliegues dependent_d
        ON dependent_d.tenant_id = dep.tenant_id
       AND dependent_d.id = dep.despliegue_id
      JOIN public.activos dependent
        ON dependent.tenant_id = dependent_d.tenant_id
       AND dependent.id = dependent_d.activo_id
      WHERE dep.tenant_id = h.tenant_id
        AND dep.depende_de_id = d.id
        AND dependent_d.dado_de_baja_en IS NULL
        AND dependent.dado_de_baja_en IS NULL
  ), '[]'::jsonb) AS dependientes_directos,
"""
_DEPENDENCIAS_NULL = "  NULL::jsonb AS dependientes_directos,\n"

# Una recertificación no demuestra por sí misma conciliación CMDB ni evidencia
# de exposición: se transfiere el resultado literal y la marca temporal.
_RECERT_SELECT = """
  rec.recertificado_en,
  rec.resultado AS recertificacion_resultado,
  rec.usuario_id AS recertificacion_usuario_id,
"""
_RECERT_NULL = """
  NULL::timestamptz AS recertificado_en,
  NULL::text AS recertificacion_resultado,
  NULL::text AS recertificacion_usuario_id,
"""
_RECERT_JOIN = """
LEFT JOIN LATERAL (
    SELECT r.recertificado_en, r.resultado, r.usuario_id::text AS usuario_id
    FROM public.recertificaciones r
    WHERE r.tenant_id = a.tenant_id AND r.activo_id = a.id
      AND r.recertificado_en <= CAST(:inicio_motor AS timestamptz)
    ORDER BY r.recertificado_en DESC, r.id DESC
    LIMIT 1
) rec ON TRUE
"""

# Seleccionar la ÚLTIMA evaluación del cruce anterior al corte del motor,
# incluso si proviene de una corrida distinta. Nunca usar ejecuciones del agente.
# El corte es transaction_timestamp() de una transacción REPEATABLE READ.
# No convertir puntaje_riesgo 0-100 de cruce a R ordinal 1-9 del motor.
_HISTORY_SELECT = """
  hist.prioridad_final::text AS prioridad_final,
  hist.puntaje_riesgo,
  hist.prioridad_base,
  hist.prioridad_piso,
  hist.evaluado_en AS cruce_evaluado_en,
  hist.corrida_id AS cruce_corrida_id,
  (hist.corrida_id = cr.id::text) AS cruce_misma_corrida,
"""
_HISTORY_NULL = """
  NULL::text AS prioridad_final,
  NULL::numeric AS puntaje_riesgo,
  NULL::smallint AS prioridad_base,
  NULL::smallint AS prioridad_piso,
  NULL::timestamptz AS cruce_evaluado_en,
  NULL::text AS cruce_corrida_id,
  NULL::boolean AS cruce_misma_corrida,
"""
_HISTORY_JOIN = """
LEFT JOIN LATERAL (
    SELECT e.prioridad_final, e.puntaje_riesgo,
           e.prioridad_base, e.prioridad_piso, e.evaluado_en,
           e.corrida_id::text AS corrida_id
    FROM public.evaluaciones e
    WHERE e.tenant_id = h.tenant_id AND e.hallazgo_id = h.id
      AND e.ejecucion_id IS NULL
      AND e.evaluado_en < CAST(:inicio_motor AS timestamptz)
    ORDER BY e.evaluado_en DESC, e.id DESC
    LIMIT 1
) hist ON TRUE
"""

_SQL_BASE = """
SELECT
  h.tenant_id::text AS tenant_id,
  h.id::text AS hallazgo_id,
  h.componente_id::text AS componente_id,
  h.cve,
  h.metodo_deteccion,
  h.estado AS hallazgo_estado,
  a.id::text AS activo_id,
  a.codigo AS activo_codigo,
  a.nombre AS activo_nombre,
  a.tipo AS activo_tipo,
  a.capa,
  a.dominio_negocio,
  a.criticidad,
  a.clasificacion_informacion,
  a.dueno_id::text AS dueno_id,
  a.dado_de_baja_en AS activo_dado_de_baja_en,
  d.id::text AS despliegue_id,
  d.ambiente,
  d.expuesto_internet,
  ROUND(EXTRACT(EPOCH FROM d.rto) / 60)::int AS rto_minutes,
  ROUND(EXTRACT(EPOCH FROM d.rpo) / 60)::int AS rpo_minutes,
  d.dado_de_baja_en AS despliegue_dado_de_baja_en,
  c.version AS componente_version,
  c.retirado_en AS componente_retirado_en,
  p.vendor, p.nombre AS producto_nombre,
__RECERT_SELECT__
  COALESCE((
      SELECT jsonb_agg(jsonb_build_object(
          'version', m.version, 'vector', m.vector,
          'puntaje_base', m.puntaje_base, 'fuente', m.fuente)
          ORDER BY m.version DESC, m.fuente)
      FROM public.cvss_metricas m WHERE m.cve = h.cve
  ), '[]'::jsonb) AS cvss_metricas,
  (k.cve IS NOT NULL) AS en_kev,
  k.uso_ransomware,
  k.fecha_limite AS kev_fecha_limite,
  ep.puntaje AS epss,
  ep.percentil AS epss_percentil,
  ep.fecha AS epss_fecha,
__DEPENDENCIAS_SELECT__
__HISTORY_SELECT__
  cr.s3_clave, cr.s3_sha256,
  cr.finalizada_en AS fuente_corrida_finalizada_en
FROM public.hallazgos h
JOIN public.componentes c ON c.tenant_id=h.tenant_id AND c.id=h.componente_id
JOIN public.despliegues d ON d.tenant_id=c.tenant_id AND d.id=c.despliegue_id
JOIN public.activos a ON a.tenant_id=d.tenant_id AND a.id=d.activo_id
JOIN public.productos p ON p.tenant_id=c.producto_tenant_id AND p.id=c.producto_id
CROSS JOIN public.corridas cr
LEFT JOIN public.kev_entradas k ON k.cve=h.cve
LEFT JOIN public.epss_vigente ep ON ep.cve=h.cve
__RECERT_JOIN__
__HISTORY_JOIN__
WHERE h.tenant_id=CAST(:tenant_id AS uuid)
  AND cr.id=CAST(:corrida_id AS uuid) AND cr.resultado='exito'
  AND h.estado NOT IN ('remediado','falso_positivo','riesgo_aceptado')
  AND c.retirado_en IS NULL AND d.dado_de_baja_en IS NULL AND a.dado_de_baja_en IS NULL
  AND (CAST(:cursor_id AS uuid) IS NULL OR h.id > CAST(:cursor_id AS uuid))
ORDER BY h.id ASC
LIMIT :limit
"""


def candidate_sql(*, include_dependencies: bool, include_history: bool) -> str:
    """Construye exclusivamente una de las cuatro consultas SQL predefinidas."""
    if not isinstance(include_dependencies, bool) or not isinstance(include_history, bool):
        raise TypeError("Los modos de lectura deben ser booleanos")
    return (_SQL_BASE
            .replace("__RECERT_SELECT__", _RECERT_SELECT if include_history else _RECERT_NULL)
            .replace("__RECERT_JOIN__", _RECERT_JOIN if include_history else "")
            .replace("__HISTORY_SELECT__", _HISTORY_SELECT if include_history else _HISTORY_NULL)
            .replace("__HISTORY_JOIN__", _HISTORY_JOIN if include_history else "")
            .replace("__DEPENDENCIAS_SELECT__", _DEPENDENCIAS_SELECT if include_dependencies else _DEPENDENCIAS_NULL))


# Compatibilidad con tests externos / scripts anteriores.
CANDIDATES_SQL = candidate_sql(include_dependencies=True, include_history=False)
CANDIDATES_SQL_MINIMAL = candidate_sql(include_dependencies=False, include_history=False)
