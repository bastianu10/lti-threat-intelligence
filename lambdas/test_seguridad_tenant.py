"""Autorización SEC-01 de usuarios nuevos en seguridad.rol_tenant. Sin base: la conexión se sustituye.
Uso: python3 -m unittest lambdas/test_seguridad_tenant.py
"""
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.modules.setdefault("pg8000", types.ModuleType("pg8000"))
sys.modules.setdefault("pg8000.native", types.ModuleType("pg8000.native"))
import seguridad_tenant as S  # noqa: E402


class Con:
    def __init__(self, hay_tabla=True, ya=False):
        self.hay, self.ya, self.sql = hay_tabla, ya, []

    def run(self, sql, **kw):
        self.sql.append((sql, kw))
        if "pg_tables" in sql:
            return [[1]] if self.hay else []
        if "SELECT 1 FROM seguridad.rol_tenant" in sql:
            return [[1]] if self.ya else []
        return []

    def inserts(self):
        return [kw for s, kw in self.sql if "INSERT INTO seguridad.rol_tenant" in s]


class Autorizar(unittest.TestCase):
    def test_sin_aprobador_no_inserta(self):
        c = Con()
        self.assertEqual(S.autorizar(c, "u_panel_decision", "motivo suficiente", None, None), "sin_aprobacion")
        self.assertEqual(c.inserts(), [])

    def test_aprobador_demasiado_corto_no_inserta(self):
        c = Con()
        self.assertEqual(S.autorizar(c, "u_panel_decision", "motivo suficiente", "  a ", "SEC-02"), "sin_aprobacion")

    def test_con_aprobador_inserta_una_vez_con_sus_datos(self):
        c = Con()
        self.assertEqual(S.autorizar(c, "u_panel_decision", "motivo suficiente", "Ana López", "SEC-02"), "autorizado")
        (kw,) = c.inserts()
        self.assertEqual((kw["r"], kw["apr"], kw["ref"]), ("u_panel_decision", "Ana López", "SEC-02"))

    def test_textos_de_plantilla_no_se_registran(self):
        for apr, ref in (("<quién aprueba>", "<ticket o acta>"), ("Nombre de quien aprueba", "SEC-02"), ("Ana López", "…"), ("Nombre real de quien aprueba", "Referencia real"), ("Ana López", "Referencia real")):
            c = Con()
            self.assertEqual(S.autorizar(c, "u_panel_decision", "motivo suficiente", apr, ref), "sin_aprobacion")
            self.assertEqual(c.inserts(), [])

    def test_ya_autorizado_no_repite(self):
        c = Con(ya=True)
        self.assertEqual(S.autorizar(c, "u_panel_alta", "motivo suficiente", "Ana López", "SEC-02"), "ya")
        self.assertEqual(c.inserts(), [])

    def test_base_sin_sec01_no_hace_nada(self):
        c = Con(hay_tabla=False)
        self.assertEqual(S.autorizar(c, "u_panel_alta", "motivo suficiente", "Ana López", "SEC-02"), "sin_sec01")


if __name__ == "__main__":
    unittest.main()
