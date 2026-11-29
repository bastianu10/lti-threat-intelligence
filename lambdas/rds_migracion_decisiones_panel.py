"""
Decisiones del dueño y calificación de asesorías desde el panel (HITL). Se corre con el usuario maestro; es seguro
repetirlo (lo corre scripts/migrar.sh).

Qué crea:
  - ti_panel_decision (NOLOGIN) y u_panel_decision (LOGIN, autenticación IAM): SOLO insertan en `decisiones`
    (columnas de la decisión) y en `retroalimentacion_asesoria`. No leen ni modifican nada más; el panel lee con
    u_dashboard, que sigue sin escrituras de decisión (P0.8).
  - aplicar_decision(): misma función que en producción (comprobada el 29-nov), con un solo cambio: también reconoce
    como PERSONA a los miembros de ti_panel_decision (toma app.usuario_id de la sesión). Sigue siendo la autoridad:
    solo el dueño del activo aplica transiciones de actor 'dueno', exige justificación/vencimiento y registra quién.
  - retroalimentacion_asesoria: calificación estructurada (útil/parcial/incorrecta + motivos de lista cerrada) de una
    asesoría concreta (hallazgo + corrida). Inmutable, una por persona y asesoría. No hay texto libre: nada de lo que
    escribe una persona llega al modelo.
  - Autoriza u_panel_decision en seguridad.rol_tenant (SEC-01) si se dan RT_APROBADO_POR y RT_REFERENCIA.

Uso: python3 lambdas/rds_migracion_decisiones_panel.py --host ... --password ...   (o vía scripts/migrar.sh)
"""
import argparse
import os
import sys

from lti_db import agregar_argumentos, conectar
from seguridad_tenant import autorizar

MOTIVOS = ("explicacion_clara", "plan_accionable", "escenario_correcto", "escenario_incorrecto",
           "aplicabilidad_incorrecta", "plan_no_aplicable", "datos_desactualizados", "prioridad_mal_explicada",
           "informacion_insuficiente")

SENTENCIAS = [
    "BEGIN",
    "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='ti_panel_decision') "
    "THEN CREATE ROLE ti_panel_decision NOLOGIN; END IF; END $$",
    "GRANT INSERT (tenant_id, hallazgo_id, estado_nuevo, justificacion, vence_en) ON decisiones TO ti_panel_decision",
    "GRANT EXECUTE ON FUNCTION tenant_actual() TO ti_panel_decision",
    "GRANT EXECUTE ON FUNCTION catalogo_global() TO ti_panel_decision",

    # Calificación de asesorías (retroalimentación al agente, sin texto libre).
    f"""CREATE TABLE IF NOT EXISTS retroalimentacion_asesoria (
        id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        tenant_id     UUID NOT NULL,
        hallazgo_id   UUID NOT NULL,
        corrida_id    UUID NOT NULL,
        usuario_id    UUID,                -- lo fija el trigger desde app.usuario_id
        calificacion  TEXT NOT NULL CHECK (calificacion IN ('util', 'parcial', 'incorrecta')),
        motivos       TEXT[] NOT NULL DEFAULT '{{}}'
                      CHECK (motivos <@ ARRAY[{", ".join("'" + m + "'" for m in MOTIVOS)}]::text[]
                             AND cardinality(motivos) <= {len(MOTIVOS)}),
        creado_en     TIMESTAMPTZ NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, hallazgo_id, corrida_id, usuario_id),
        FOREIGN KEY (tenant_id, hallazgo_id) REFERENCES hallazgos (tenant_id, id),
        FOREIGN KEY (tenant_id, usuario_id)  REFERENCES usuarios  (tenant_id, id)
    )""",
    "ALTER TABLE retroalimentacion_asesoria ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE retroalimentacion_asesoria FORCE ROW LEVEL SECURITY",
    "DROP POLICY IF EXISTS p_tenant ON retroalimentacion_asesoria",
    "CREATE POLICY p_tenant ON retroalimentacion_asesoria USING (tenant_id = tenant_actual()) "
    "WITH CHECK (tenant_id = tenant_actual())",
    """CREATE OR REPLACE FUNCTION fijar_usuario_retroalimentacion() RETURNS trigger
       LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
       BEGIN
           NEW.usuario_id := nullif(current_setting('app.usuario_id', true), '')::uuid;
           IF NEW.usuario_id IS NULL THEN
               RAISE EXCEPTION 'Sesión sin usuario autenticado (app.usuario_id)';
           END IF;
           NEW.creado_en := now();
           RETURN NEW;
       END $$""",
    "DROP TRIGGER IF EXISTS trg_retro_usuario ON retroalimentacion_asesoria",
    "CREATE TRIGGER trg_retro_usuario BEFORE INSERT ON retroalimentacion_asesoria "
    "FOR EACH ROW EXECUTE FUNCTION fijar_usuario_retroalimentacion()",
    "DROP TRIGGER IF EXISTS trg_retroalimentacion_asesoria_inmutable ON retroalimentacion_asesoria",
    "CREATE TRIGGER trg_retroalimentacion_asesoria_inmutable BEFORE UPDATE OR DELETE ON retroalimentacion_asesoria "
    "FOR EACH ROW EXECUTE FUNCTION impedir_modificacion()",
    "GRANT INSERT (tenant_id, hallazgo_id, corrida_id, calificacion, motivos) ON retroalimentacion_asesoria "
    "TO ti_panel_decision",
    "GRANT SELECT ON retroalimentacion_asesoria TO ti_dashboard",

    # aplicar_decision(): igual a la de producción salvo la condición de PERSONA (ti_dashboard o ti_panel_decision).
    """CREATE OR REPLACE FUNCTION aplicar_decision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    v_estado    TEXT;
    v_dueno     UUID;
    v_t         transiciones_estado%ROWTYPE;
BEGIN
    IF pg_has_role(session_user, 'ti_dashboard', 'MEMBER')
       OR pg_has_role(session_user, 'ti_panel_decision', 'MEMBER') THEN
        NEW.usuario_id := nullif(current_setting('app.usuario_id', true), '')::uuid;
        NEW.servicio   := NULL;
        IF NEW.usuario_id IS NULL THEN
            RAISE EXCEPTION 'Sesión sin usuario autenticado (app.usuario_id)';
        END IF;
    ELSE
        NEW.usuario_id := NULL;
        NEW.servicio   := session_user;
    END IF;

    SELECT h.estado, a.dueno_id INTO v_estado, v_dueno
      FROM hallazgos h
      JOIN componentes c ON c.tenant_id = h.tenant_id AND c.id = h.componente_id
      JOIN despliegues d ON d.tenant_id = c.tenant_id AND d.id = c.despliegue_id
      JOIN activos     a ON a.tenant_id = d.tenant_id AND a.id = d.activo_id
     WHERE h.tenant_id = NEW.tenant_id AND h.id = NEW.hallazgo_id
       FOR UPDATE OF h;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Hallazgo % inexistente en la organización', NEW.hallazgo_id;
    END IF;

    SELECT * INTO v_t FROM transiciones_estado
     WHERE desde = v_estado AND hacia = NEW.estado_nuevo;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Transición % -> % no permitida', v_estado, NEW.estado_nuevo;
    END IF;

    IF v_t.actor = 'dueno' AND NEW.usuario_id IS DISTINCT FROM v_dueno THEN
        RAISE EXCEPTION 'Solo el dueño del activo puede aplicar % -> %', v_estado, NEW.estado_nuevo;
    END IF;
    IF v_t.actor = 'sistema' AND NEW.servicio IS NULL THEN
        RAISE EXCEPTION 'La transición % -> % solo la ejecuta el sistema', v_estado, NEW.estado_nuevo;
    END IF;
    IF v_t.requiere_justificacion AND length(btrim(coalesce(NEW.justificacion, ''))) < 20 THEN
        RAISE EXCEPTION 'La transición a % exige justificación (mín. 20 caracteres)', NEW.estado_nuevo;
    END IF;
    IF v_t.requiere_vencimiento THEN
        IF NEW.vence_en IS NULL OR NEW.vence_en <= current_date
           OR NEW.vence_en > current_date + 365 THEN
            RAISE EXCEPTION 'La transición a % exige vencimiento entre mañana y 365 días', NEW.estado_nuevo;
        END IF;
    ELSE
        NEW.vence_en := NULL;
    END IF;

    NEW.decidido_en := now();
    UPDATE hallazgos SET estado = NEW.estado_nuevo
     WHERE tenant_id = NEW.tenant_id AND id = NEW.hallazgo_id;
    RETURN NEW;
END $$""",

    # Usuario de conexión (IAM: token de 15 min, sin contraseña en la Lambda).
    "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='u_panel_decision') "
    "THEN CREATE ROLE u_panel_decision LOGIN; END IF; END $$",
    "GRANT rds_iam TO u_panel_decision",
    "GRANT ti_panel_decision TO u_panel_decision",
    "COMMIT",
]


def main():
    ap = argparse.ArgumentParser()
    agregar_argumentos(ap, "lti_app")
    ap.add_argument("--aprobado-por", default=os.environ.get("RT_APROBADO_POR"))
    ap.add_argument("--referencia", default=os.environ.get("RT_REFERENCIA"))
    args = ap.parse_args()
    con = conectar(args)
    if not con.run("SELECT 1 FROM pg_tables WHERE schemaname='public' AND tablename='decisiones'"):
        sys.exit("Falta el esquema v3: corre primero rds_crear_esquema.py")
    for s in SENTENCIAS:
        con.run(s)
    autorizar(con, "u_panel_decision",
              "Decisiones del dueño y calificación de asesorías desde el panel (HITL): u_panel_decision solo inserta "
              "en decisiones y retroalimentacion_asesoria", args.aprobado_por, args.referencia)
    p = con.run("""
        SELECT has_column_privilege('ti_panel_decision','decisiones','estado_nuevo','INSERT'),
               has_table_privilege('ti_panel_decision','decisiones','SELECT'),
               has_table_privilege('ti_panel_decision','hallazgos','UPDATE'),
               has_table_privilege('ti_dashboard','decisiones','INSERT'),
               has_column_privilege('ti_dashboard','decisiones','estado_nuevo','INSERT')""")[0]
    print(f"Listo: INSERT decisiones={p[0]} (True), SELECT decisiones={p[1]} (False), UPDATE hallazgos={p[2]} (False); "
          f"ti_dashboard INSERT decisiones={p[3] or p[4]} (False).")
    con.close()


if __name__ == "__main__":
    main()
