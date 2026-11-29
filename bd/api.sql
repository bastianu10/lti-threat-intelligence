-- Metricas diarias para el tablero (tendencia y cambios contra hace 7 dias) y permisos de lectura que usa la API.
-- Se corre UNA vez con el usuario maestro; es seguro repetirlo.
BEGIN;

CREATE TABLE IF NOT EXISTS metricas_diarias (
    tenant_id          UUID NOT NULL REFERENCES organizaciones(id),
    dia                DATE NOT NULL,
    criticas           INTEGER NOT NULL,
    altas              INTEGER NOT NULL,
    medias             INTEGER NOT NULL,
    bajas              INTEGER NOT NULL,
    kev                INTEGER NOT NULL,
    epss_alto          INTEGER NOT NULL,
    sla_por_vencer     INTEGER NOT NULL,
    activos_expuestos  INTEGER NOT NULL,
    activos_total      INTEGER NOT NULL,
    sin_registrar      INTEGER NOT NULL,
    calculado_en       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, dia)
);

ALTER TABLE metricas_diarias ENABLE ROW LEVEL SECURITY;
ALTER TABLE metricas_diarias FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_tenant ON metricas_diarias;
CREATE POLICY p_tenant ON metricas_diarias USING (tenant_id = tenant_actual())
    WITH CHECK (tenant_id = tenant_actual());

-- La API lee el catalogo y guarda la foto diaria de numeros (solo en esta tabla).
GRANT SELECT ON cvss_metricas, vulnerabilidades, kev_entradas, epss_vigente TO ti_dashboard;
GRANT SELECT, INSERT, UPDATE ON metricas_diarias TO ti_dashboard;

-- Hallazgos que ya se avisaron por Slack (para no repetir el mismo aviso en cada ejecucion).
CREATE TABLE IF NOT EXISTS alertas_enviadas (
    tenant_id    UUID NOT NULL,
    hallazgo_id  UUID NOT NULL,
    enviado_en   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, hallazgo_id),
    FOREIGN KEY (tenant_id, hallazgo_id) REFERENCES hallazgos (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE alertas_enviadas ENABLE ROW LEVEL SECURITY;
ALTER TABLE alertas_enviadas FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_tenant ON alertas_enviadas;
CREATE POLICY p_tenant ON alertas_enviadas USING (tenant_id = tenant_actual())
    WITH CHECK (tenant_id = tenant_actual());
GRANT SELECT ON alertas_enviadas TO ti_dashboard;   -- P0.8: solo lectura (ver REVOKE al final)

COMMIT;

-- P0.3: autoridad de prioridad. La prioridad oficial sale SOLO de evaluaciones deterministas
-- (ejecucion_id IS NULL; ck_determinista garantiza final = LEAST(base, piso)). Una evaluacion con
-- ejecucion_id (agente) nunca fija prioridad_final, SLA, no_aplica ni inclusion en KPIs/Slack.
-- Mismas columnas y orden que antes: CREATE OR REPLACE no rompe v_lista_oficial ni la API.
BEGIN;

CREATE OR REPLACE VIEW v_hallazgos_tablero WITH (security_invoker = true) AS
SELECT h.tenant_id, h.id AS hallazgo_id, h.cve, h.estado, e.es_cerrado, h.detectado_en,
       a.id AS activo_id, a.codigo AS activo_codigo, a.nombre AS activo, a.criticidad,
       a.dominio_negocio, a.dueno_id,
       d.id AS despliegue_id, d.ambiente, d.expuesto_internet,
       p.vendor, p.nombre AS producto, c.version,
       ev.prioridad_final, ev.puntaje_riesgo, ev.evaluado_en,
       EXISTS (SELECT 1 FROM evaluacion_senales s
                WHERE s.evaluacion_id = ev.id AND s.tipo = 'motivo_revision') AS requiere_revision_humana,
       (k.cve IS NOT NULL) AS en_kev,
       ep.puntaje AS epss,
       LEAST((h.detectado_en::date + sla.dias), k.fecha_limite) AS fecha_limite
  FROM hallazgos h
  JOIN estados_hallazgo e ON e.codigo = h.estado
  JOIN componentes c ON c.tenant_id = h.tenant_id AND c.id = h.componente_id
  JOIN productos   p ON p.tenant_id = c.producto_tenant_id AND p.id = c.producto_id
  JOIN despliegues d ON d.tenant_id = c.tenant_id AND d.id = c.despliegue_id
  JOIN activos     a ON a.tenant_id = d.tenant_id AND a.id = d.activo_id
  LEFT JOIN LATERAL (
        SELECT x.* FROM evaluaciones x
         WHERE x.tenant_id = h.tenant_id AND x.hallazgo_id = h.id
           AND x.ejecucion_id IS NULL                      -- P0.3: solo determinista
         ORDER BY x.evaluado_en DESC, x.id DESC LIMIT 1) ev ON TRUE
  LEFT JOIN kev_entradas  k   ON k.cve = h.cve
  LEFT JOIN epss_vigente  ep  ON ep.cve = h.cve
  LEFT JOIN politicas_sla sla ON sla.tenant_id = h.tenant_id AND sla.nivel = ev.prioridad_final;

-- Lista oficial = hallazgos abiertos con la prioridad determinista. El agente es una dimension aparte:
-- evaluado_por_agente y agente_activo son informativos y no filtran ni cuentan nada oficial.
GRANT SELECT ON ejecuciones_agente TO ti_dashboard;
CREATE OR REPLACE VIEW v_lista_oficial WITH (security_invoker = true) AS
SELECT v.*,
       EXISTS (SELECT 1 FROM evaluaciones ea
                WHERE ea.tenant_id = v.tenant_id AND ea.hallazgo_id = v.hallazgo_id
                  AND ea.ejecucion_id IS NOT NULL) AS evaluado_por_agente,
       EXISTS (SELECT 1 FROM evaluacion_senales s
                WHERE s.evaluacion_id = ev.id AND s.codigo = 'no_aplica') AS no_aplica,
       EXISTS (SELECT 1 FROM ejecuciones_agente x
                WHERE x.resultado IN ('exito','parcial')
                  AND x.finalizada_en > now() - interval '3 days') AS agente_activo
  FROM v_hallazgos_tablero v
  LEFT JOIN LATERAL (
        SELECT e.id FROM evaluaciones e
         WHERE e.tenant_id = v.tenant_id AND e.hallazgo_id = v.hallazgo_id
           AND e.ejecucion_id IS NULL                      -- P0.3: no_aplica solo de la evaluacion determinista
         ORDER BY e.evaluado_en DESC, e.id DESC LIMIT 1) ev ON TRUE;
GRANT SELECT ON v_lista_oficial TO ti_dashboard;

-- El guard ya no escribe evaluaciones: la asesoria del agente vive en S3 (agente_asesor.py).
-- Ningun usuario de login es miembro de ti_output_guard (rds_crear_esquema.py); se conserva
-- INSERT en ejecuciones_agente (bitacora de corridas).
REVOKE INSERT ON evaluaciones, evaluacion_senales FROM ti_output_guard;

COMMIT;

-- P0.8: el panel observa; no registra decisiones. ti_dashboard tenia INSERT por columnas en decisiones
-- (estado_nuevo, justificacion, vence_en...) sin que la API lo usara: el unico que escribe decisiones es el
-- cruce (ti_cruce, reaperturas) y el trigger aplicar_decision(). Un flujo de aprobacion del dueno tendra su propio
-- rol acotado (como ti_panel_alta), con autenticacion, auditoria e idempotencia. Revocar a nivel tabla quita
-- tambien los privilegios por columna; es seguro repetirlo.
BEGIN;
REVOKE INSERT ON decisiones FROM ti_dashboard;
-- alertas_enviadas solo la escribia la accion 'marcar' de api_datos, que ningun flujo invocaba y ya no existe
-- (los avisos los registra lti-notificador-rds en su tabla 'notificaciones'). Se conserva la tabla (historial).
REVOKE INSERT ON alertas_enviadas FROM ti_dashboard;
COMMIT;
