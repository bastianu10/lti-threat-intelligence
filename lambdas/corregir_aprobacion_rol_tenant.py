"""
Corrige quién aprobó y con qué referencia las autorizaciones SEC-01 de u_panel_alta y u_panel_decision, que el
29-nov quedaron registradas con los textos de ejemplo '<quién aprueba>' y '<ticket o acta>'.
Solo toca filas que aún tienen esos textos de ejemplo. La bitácora inmutable registra el UPDATE (antes y después).
Lo corre scripts/corregir_aprobacion.sh (túnel + clave maestra); pide confirmación.
"""
import argparse
import sys

from lti_db import agregar_argumentos, conectar
from seguridad_tenant import valor_real

ROLES = ("u_panel_alta", "u_panel_decision")
EJEMPLO_APR, EJEMPLO_REF = "<quién aprueba>", "<ticket o acta>"


valido = valor_real


def main():
    ap = argparse.ArgumentParser()
    agregar_argumentos(ap, "lti_app")
    ap.add_argument("--aprobado-por", required=True)
    ap.add_argument("--referencia", required=True)
    ap.add_argument("--si", action="store_true", help="aplica sin preguntar")
    args = ap.parse_args()
    if not valido(args.aprobado_por) or not valido(args.referencia):
        sys.exit("DETENIDO: escribe el nombre real de quien aprueba y la referencia real (sin <, >, … ni textos de ejemplo).")
    con = conectar(args)
    filas = con.run("SELECT rol::text, aprobado_por, referencia FROM seguridad.rol_tenant "
                    "WHERE rol = ANY(CAST(:r AS name[])) AND (aprobado_por = :a OR referencia = :f) ORDER BY 1",
                    r="{" + ",".join(ROLES) + "}", a=EJEMPLO_APR, f=EJEMPLO_REF)
    if not filas:
        print("No hay filas con los textos de ejemplo: nada que corregir.")
        return
    print("Filas a corregir:")
    for f in filas:
        print(f"  {f[0]}: aprobado_por={f[1]!r} referencia={f[2]!r}  ->  {args.aprobado_por.strip()!r} / {args.referencia.strip()!r}")
    if not args.si and input("Escribe SI para aplicar: ").strip() != "SI":
        print("Cancelado. No se cambió nada.")
        return
    con.run("BEGIN")
    con.run("UPDATE seguridad.rol_tenant SET aprobado_por = :ap, referencia = :rf "
            "WHERE rol = ANY(CAST(:r AS name[])) AND (aprobado_por = :a OR referencia = :f)",
            ap=args.aprobado_por.strip(), rf=args.referencia.strip(), r="{" + ",".join(ROLES) + "}",
            a=EJEMPLO_APR, f=EJEMPLO_REF)
    con.run("COMMIT")
    for f in con.run("SELECT rol::text, aprobado_por, referencia FROM seguridad.rol_tenant "
                     "WHERE rol = ANY(CAST(:r AS name[])) ORDER BY 1", r="{" + ",".join(ROLES) + "}"):
        print(f"  ahora {f[0]}: {f[1]} / {f[2]}")
    print("Listo. La bitácora seguridad.rol_tenant_bitacora registra el cambio (antes y después).")
    con.close()


if __name__ == "__main__":
    main()
