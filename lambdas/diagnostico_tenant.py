"""
Diagnostico de SOLO LECTURA: alta de activos (u_panel_alta) y precondiciones de la migracion P0.3.
Se conecta como maestro (lti_app) por el tunel y reporta:
  - cuantos usuarios/activos hay bajo el tenant de Lyft (el que usa la API),
  - si u_dashboard/ti_dashboard/u_panel_alta/ti_panel_alta tienen BYPASSRLS,
  - (si el rol lo permite) el reparto real de usuarios por tenant.
No escribe nada. Lo corre scripts/diagnostico.sh con el tunel abierto.
"""
import argparse
from lti_db import agregar_argumentos, conectar, TENANT_LYFT


def main():
    ap = argparse.ArgumentParser()
    agregar_argumentos(ap, "lti_app")
    con = conectar(ap.parse_args())
    con.run("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")   # la base rechaza cualquier escritura
    con.run("SELECT set_config('app.tenant_id', :t, false)", t=TENANT_LYFT)
    u = con.run("SELECT count(*) FROM usuarios")[0][0]
    a = con.run("SELECT count(*) FROM activos")[0][0]
    print(f"Con tenant Lyft ({TENANT_LYFT}): usuarios={u}, activos={a}")
    print("Roles (BYPASSRLS y config por rol):")
    for r in con.run("SELECT rolname, rolbypassrls, rolconfig FROM pg_roles "
                     "WHERE rolname IN ('u_dashboard','ti_dashboard','u_panel_alta','ti_panel_alta') ORDER BY rolname"):
        print(f"  {r[0]:<16} bypassrls={r[1]}  rolconfig={r[2]}")
    try:
        con.run("SET row_security = off")
        filas = con.run("SELECT tenant_id::text, count(*) FROM usuarios GROUP BY 1 ORDER BY 2 DESC")
        print("Reparto real de usuarios por tenant (row_security off):")
        for t, n in filas:
            marca = "  <- Lyft" if t == TENANT_LYFT else ""
            print(f"  {t}  {n}{marca}")
    except Exception as e:
        print("No se pudo listar por tenant (row_security off):", type(e).__name__, str(e)[:100])
    p0_3(con)
    datos_hir(con)
    escrituras_dashboard(con)
    con.close()


def escrituras_dashboard(con):
    """P0.8: el rol del panel (ti_dashboard) solo deberia escribir metricas_diarias (la foto diaria del snapshot)."""
    print("P0.8 escrituras de ti_dashboard:")
    t = con.run("""SELECT table_name, string_agg(privilege_type, ',' ORDER BY privilege_type)
                      FROM information_schema.role_table_grants
                     WHERE grantee = 'ti_dashboard' AND privilege_type NOT IN ('SELECT','REFERENCES','TRIGGER')
                     GROUP BY 1 ORDER BY 1""")
    print("  por tabla: " + (", ".join(f"{a}:{b}" for a, b in t) or "ninguna"))
    c = con.run("""SELECT table_name, privilege_type, string_agg(column_name, ',' ORDER BY column_name)
                      FROM information_schema.column_privileges
                     WHERE grantee = 'ti_dashboard' AND privilege_type NOT IN ('SELECT','REFERENCES')
                     GROUP BY 1, 2 ORDER BY 1""")
    print("  por columna: " + (", ".join(f"{a}:{b}({x})" for a, b, x in c) or "ninguna"))
    g = con.run("""SELECT DISTINCT grantor FROM information_schema.column_privileges
                    WHERE grantee = 'ti_dashboard' AND table_name = 'decisiones' AND privilege_type = 'INSERT'""")
    dueno = con.run("SELECT tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = 'decisiones'")
    print(f"  decisiones: dueno={dueno[0][0] if dueno else '?'} · concedido por={[x[0] for x in g] or '-'} · "
          f"rol actual={con.run('SELECT current_user')[0][0]}")
    print("  acl decisiones: " + str(con.run("SELECT relacl::text FROM pg_class WHERE relname = 'decisiones'")[0][0]))
    print("  acl por columna (ti_dashboard): " + str([r[0] + ":" + r[1] for r in con.run(
        "SELECT attname, attacl::text FROM pg_attribute WHERE attrelid = 'decisiones'::regclass "
        "AND attacl IS NOT NULL AND attacl::text LIKE '%ti_dashboard%'")]))


def datos_hir(con):
    """Disponibilidad de datos para las visualizaciones H (dependencias), I (responsables) y R (historial)."""
    print("Datos para H/I/R (tenant Lyft):")
    con.run("SELECT set_config('app.tenant_id', :t, false)", t=TENANT_LYFT)
    consultas = {
        "dependencias entre despliegues": "SELECT count(*) FROM despliegue_dependencias",
        "  por tipo": "SELECT string_agg(tipo || '=' || n, ', ') FROM (SELECT tipo, count(*) n FROM despliegue_dependencias GROUP BY 1) x",
        "  despliegues con hallazgo abierto y alguna dependencia": "SELECT count(DISTINCT v.despliegue_id) FROM v_hallazgos_tablero v "
            "JOIN despliegue_dependencias d ON d.despliegue_id = v.despliegue_id OR d.depende_de_id = v.despliegue_id WHERE NOT v.es_cerrado",
        "activos con equipo asignado": "SELECT count(*) FILTER (WHERE equipo_id IS NOT NULL) || ' de ' || count(*) FROM activos WHERE dado_de_baja_en IS NULL",
        "equipos": "SELECT count(*) FROM equipos",
        "recertificaciones": "SELECT count(*) FROM recertificaciones",
        "evaluaciones (historial de prioridad)": "SELECT count(*) || ' en ' || count(DISTINCT hallazgo_id) || ' hallazgos, ' || count(DISTINCT evaluado_en::date) || ' dias' FROM evaluaciones",
        "  hallazgos con mas de una prioridad en su historial": "SELECT count(*) FROM (SELECT hallazgo_id FROM evaluaciones WHERE ejecucion_id IS NULL GROUP BY 1 HAVING count(DISTINCT prioridad_final) > 1) x",
        "hallazgos (todos) y detectados por dia": "SELECT count(*) || ' total, ' || count(DISTINCT detectado_en::date) || ' dias distintos de deteccion' FROM hallazgos",
        "decisiones (transiciones de estado)": "SELECT count(*) FROM decisiones",
        "metricas_diarias (dias)": "SELECT count(*) || ' (' || coalesce(min(dia)::text,'-') || ' a ' || coalesce(max(dia)::text,'-') || ')' FROM metricas_diarias",
    }
    for etq, sql in consultas.items():
        try:
            print(f"  {etq}: {con.run(sql)[0][0]}")
        except Exception as e:
            print(f"  {etq}: error {type(e).__name__} {str(e)[:80]}")


def p0_3(con):
    """Precondiciones de la migracion P0.3 (bd/api.sql): evaluaciones del agente y miembros de ti_output_guard."""
    print("P0.3 (autoridad de prioridad; ver bd/api.sql):")
    try:
        con.run("SELECT set_config('app.tenant_id', :t, false)", t=TENANT_LYFT)
        n, h = con.run("SELECT count(*), count(DISTINCT hallazgo_id) FROM evaluaciones WHERE ejecucion_id IS NOT NULL")[0]
        print(f"  evaluaciones del agente (tenant Lyft): {n} en {h} hallazgos  -> {'CAMBIA prioridades oficiales' if n else 'la migracion no mueve cifras'}")
        if n:
            for hid, ag, det in con.run("""
                    SELECT u.hallazgo_id::text, u.prioridad_final,
                           (SELECT d.prioridad_final FROM evaluaciones d WHERE d.tenant_id = u.tenant_id
                               AND d.hallazgo_id = u.hallazgo_id AND d.ejecucion_id IS NULL
                             ORDER BY d.evaluado_en DESC, d.id DESC LIMIT 1)
                      FROM (SELECT DISTINCT ON (hallazgo_id) * FROM evaluaciones
                             ORDER BY hallazgo_id, evaluado_en DESC, id DESC) u
                     WHERE u.ejecucion_id IS NOT NULL LIMIT 20"""):
                print(f"    {hid}: vigente (agente) P{ag} -> tras migrar {'P' + str(det) if det else 'sin prioridad'}")
    except Exception as e:
        print("  no se pudo contar evaluaciones:", type(e).__name__, str(e)[:100])
    try:
        filas = con.run("""SELECT r.rolname, r.rolcanlogin FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member
                            WHERE m.roleid = 'ti_output_guard'::regrole ORDER BY 1""")
        print(f"  miembros de ti_output_guard: {', '.join(f'{r}(login={l})' for r, l in filas) or 'ninguno'}")
        g = con.run("""SELECT table_name, privilege_type FROM information_schema.role_table_grants
                        WHERE grantee = 'ti_output_guard' AND privilege_type <> 'SELECT' ORDER BY 1, 2""")
        print(f"  escrituras vigentes de ti_output_guard: {', '.join(f'{t}:{p}' for t, p in g) or 'ninguna'}")
    except Exception as e:
        print("  no se pudo revisar ti_output_guard:", type(e).__name__, str(e)[:100])
    try:
        for v in ("v_hallazgos_tablero", "v_lista_oficial"):
            d = con.run("SELECT pg_get_viewdef(CAST(:v AS regclass))", v=v)[0][0]
            print(f"  {v}: filtro determinista {'PRESENTE' if 'ejecucion_id IS NULL' in d else 'AUSENTE'}")
        n, sp = con.run("SELECT count(*), count(*) FILTER (WHERE prioridad_final IS NULL) FROM v_lista_oficial "
                        "WHERE NOT es_cerrado AND NOT no_aplica")[0]
        print(f"  lista oficial abierta: {n} hallazgos ({sp} sin prioridad)")
    except Exception as e:
        print("  no se pudo revisar las vistas:", type(e).__name__, str(e)[:100])


if __name__ == "__main__":
    main()
