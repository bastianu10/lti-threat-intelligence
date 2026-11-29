"""SEC-01 (ver bd/seguridad.sql): tenant_actual() solo devuelve el tenant si seguridad.rol_tenant autoriza al usuario
de la sesion. Autorizar un usuario nuevo es un registro de gobierno (queda en una bitacora inmutable): exige quien
aprueba y una referencia. Sin ellos NO se inserta nada y solo se avisa."""
import re

from lti_db import TENANT_LYFT


def valor_real(v):
    """Rechaza vacios y textos de plantilla (<...>, …, «Nombre de quien aprueba»): el 29-nov quedaron registrados asi."""
    v = (v or "").strip()
    t = v.lower()
    return len(v) >= 3 and not re.search(r"[<>…]", v) and not any(x in t for x in (
        "quien aprueba", "quién aprueba", "ticket o acta", "sec-xx", "pendiente", "nombre real", "referencia real",
        "nombre apellido", "ejemplo"))


def autorizar(con, rol, motivo, aprobado_por, referencia, tenant=TENANT_LYFT):
    """Devuelve 'ya', 'autorizado', 'sin_aprobacion' o 'sin_sec01'."""
    if not con.run("SELECT 1 FROM pg_tables WHERE schemaname = 'seguridad' AND tablename = 'rol_tenant'"):
        print("seguridad.rol_tenant no existe (base sin SEC-01): no hace falta autorizar", rol)
        return "sin_sec01"
    if con.run("SELECT 1 FROM seguridad.rol_tenant WHERE rol = :r AND tenant_id = CAST(:t AS uuid)", r=rol, t=tenant):
        print(f"{rol} ya esta autorizado para el tenant en seguridad.rol_tenant.")
        return "ya"
    aprobado, ref = (aprobado_por or "").strip(), (referencia or "").strip()
    if not valor_real(aprobado) or not valor_real(ref):
        print(f"AVISO: {rol} NO esta autorizado en seguridad.rol_tenant: con su sesion no vera datos del tenant.\n"
              f"       Para autorizarlo: RT_APROBADO_POR='<quien aprueba>' RT_REFERENCIA='<ticket o acta>' bash scripts/migrar.sh")
        return "sin_aprobacion"
    con.run("BEGIN")
    con.run("""INSERT INTO seguridad.rol_tenant (rol, tenant_id, referencia, aprobado_por, motivo)
               VALUES (:r, CAST(:t AS uuid), :ref, :apr, :mot) ON CONFLICT (rol, tenant_id) DO NOTHING""",
            r=rol, t=tenant, ref=ref, apr=aprobado, mot=motivo)
    con.run("COMMIT")
    print(f"{rol} autorizado para el tenant (referencia {ref}, aprobado por {aprobado}); queda en la bitacora.")
    return "autorizado"
