"""P0.4 en el notificador real: un hallazgo sin prioridad no se imputa como baja ni desaparece de los conteos.
Sin base de datos ni AWS. Uso: python3 -m unittest discover -s produccion/lti-notificador-rds -p 'test_*.py'
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import consultas as Q  # noqa: E402
import mensajes as M  # noqa: E402

HOY = date(2026, 11, 28)
PANO = {"total": 5, "p1": 1, "p2": 1, "p3": 0, "p4": 1, "sin_prioridad": 2, "kev": 0, "vencidos": 0, "pronto": 0,
        "sistemas": 3, "cves": 4, "kev_cves": 0, "pendientes_dueno": 1}


def fila(cve, p):
    return {"hallazgo_id": cve, "cve": cve, "activo_codigo": "envoy-gateway", "prioridad_final": p,
            "en_kev": False, "fecha_limite": None}


class SinPrioridad(unittest.TestCase):
    def test_panorama_no_excluye_nulos_y_los_cuenta(self):
        donde = Q.PANORAMA.split("WHERE t.tenant_id", 1)[1]
        self.assertNotIn("prioridad_final IS NOT NULL", donde)
        self.assertIn("prioridad_final IS NULL) AS sin_prioridad", Q.PANORAMA)

    def test_conteo_niveles_no_imputa_baja(self):
        txt = M._conteo_niveles([fila("CVE-2026-0001", None), fila("CVE-2026-0002", 4), fila("CVE-2026-0003", 1)])
        self.assertIn("1 bajo", txt)            # el P4 real sigue siendo uno
        self.assertIn("1 sin prioridad", txt)   # el nulo va aparte
        self.assertNotIn("2 bajos", txt)

    def test_conteo_niveles_sin_nulos_igual_que_antes(self):
        self.assertEqual(M._conteo_niveles([fila("CVE-2026-0002", 4), fila("CVE-2026-0003", 1)]), "1 crítico · 1 bajo")

    def test_diario_muestra_sin_prioridad(self):
        r = M.resumen_diario([], PANO, [], HOY.isoformat())
        self.assertIn("5 abiertos", r["title"])
        self.assertIn("Sin prioridad 2", r["body"])

    def test_diario_sin_nulos_no_agrega_nada(self):
        r = M.resumen_diario([], dict(PANO, sin_prioridad=0, total=3), [], HOY.isoformat())
        self.assertNotIn("Sin prioridad", r["body"])

    def test_semanal_muestra_sin_prioridad(self):
        r = M.ejecutivo_semanal(PANO, {"nuevos": 0, "cerrados": 0, "reabiertos": 0}, [], {}, HOY)
        self.assertIn("2 sin prioridad", r["body"])


if __name__ == "__main__":
    unittest.main()
