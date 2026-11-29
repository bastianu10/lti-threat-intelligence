"""P0.4 en el reporte semanal: un hallazgo sin prioridad (NULL) no se imputa como P4 ni rompe el reporte.
(Los avisos de Slack ya no estan en esta Lambda: los arma lti-notificador-rds, ver produccion/.)
Uso: python3 -m unittest backend/api_panel/test_reporte_sin_prioridad.py
"""
import datetime
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.modules.setdefault("lti_db", types.SimpleNamespace(TENANT_LYFT="11111111-1111-1111-1111-111111111111"))
import api_datos  # noqa: E402


def fila(cve, prio, activo="envoy-gateway"):
    return {"id": cve + activo, "cve": cve, "activo_codigo": activo, "expuesto_internet": False,
            "prioridad_final": prio, "puntaje_riesgo": 10, "en_kev": False, "epss": None,
            "fecha_limite": datetime.date.today() + datetime.timedelta(days=30), "cvss": None}


class SinPrioridad(unittest.TestCase):
    def test_por_cve_no_imputa_p4_y_ordena_nulos_al_final(self):
        cves = api_datos._por_cve([fila("CVE-2026-0001", None), fila("CVE-2026-0002", 4), fila("CVE-2026-0003", 1)])
        self.assertEqual([x["nivel"] for x in cves], [1, 4, None])

    def test_por_cve_un_nulo_y_un_p2_toma_p2(self):
        cves = api_datos._por_cve([fila("CVE-2026-0009", None, "a"), fila("CVE-2026-0009", 2, "b")])
        self.assertEqual(cves[0]["nivel"], 2)

    def test_min_nivel_no_compara_con_none(self):
        self.assertEqual(api_datos._min_nivel(None, 3), 3)
        self.assertEqual(api_datos._min_nivel(2, None), 2)
        self.assertIsNone(api_datos._min_nivel(None, None))
        self.assertEqual(api_datos._min_nivel(3, 1), 1)

    def test_handler_ya_no_arma_avisos(self):
        api_datos._con = lambda: types.SimpleNamespace(close=lambda: None)
        r = api_datos.handler({"accion": "alerta", "resumen": True, "rawPath": ""}, None)
        self.assertEqual(r["statusCode"], 404)


if __name__ == "__main__":
    unittest.main()
