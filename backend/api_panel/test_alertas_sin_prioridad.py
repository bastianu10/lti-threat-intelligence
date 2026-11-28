"""P0.4: un hallazgo sin prioridad (prioridad_final NULL) NO se cuenta ni se muestra como P4/baja
en los mensajes de Slack (alerta y resumen diario). Sin base de datos: _q se sustituye.
Uso: python3 -m unittest backend/api_panel/test_alertas_sin_prioridad.py
"""
import datetime
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.modules.setdefault("lti_db", types.SimpleNamespace(TENANT_LYFT="11111111-1111-1111-1111-111111111111"))
import api_datos  # noqa: E402


def fila(cve, prio, activo="envoy-gateway", kev=False):
    return {"id": cve + activo, "cve": cve, "activo_codigo": activo, "expuesto_internet": False,
            "prioridad_final": prio, "puntaje_riesgo": 10, "en_kev": kev, "epss": None,
            "fecha_limite": datetime.date.today() + datetime.timedelta(days=30), "cvss": None}


class SinPrioridad(unittest.TestCase):
    def correr(self, fn, filas):
        orig = api_datos._q
        api_datos._q = lambda con, sql, **kw: filas
        try:
            return fn(None, {"slack": True, "resumen": True, "minPrio": "baja", "epss": 0.9})
        finally:
            api_datos._q = orig

    def test_solo_nulos_no_es_baja_ni_sin_hallazgos(self):
        r = self.correr(api_datos.resumen_diario, [fila("CVE-2026-0001", None)])
        self.assertNotIn("🟢", r["title"] + r["body"])
        self.assertNotIn("baja", r["body"])
        self.assertNotIn("Sin hallazgos", r["body"])
        self.assertIn("1 sin prioridad", r["body"])
        self.assertIn("sin prioridad asignada", r["body"])

    def test_mezcla_ordena_nulos_al_final_y_los_cuenta_aparte(self):
        filas = [fila("CVE-2026-0001", None), fila("CVE-2026-0002", 4), fila("CVE-2026-0003", 1)]
        r = self.correr(api_datos.alerta, filas)
        self.assertTrue(r["title"].startswith("🔴"))
        self.assertIn("🔴 1 crítica", r["body"])
        self.assertIn("🟢 1 baja", r["body"])          # el P4 real sigue contando como P4
        self.assertIn("⚪ 1 sin prioridad", r["body"])  # el nulo no se suma a P4
        b = r["body"]
        self.assertLess(b.index("CVE-2026-0002"), b.index("CVE-2026-0001"))

    def test_cve_con_un_nulo_y_un_p2_toma_p2(self):
        cves = api_datos._por_cve([fila("CVE-2026-0009", None, "a"), fila("CVE-2026-0009", 2, "b")])
        self.assertEqual(cves[0]["nivel"], 2)


if __name__ == "__main__":
    unittest.main()
