"""S: salud del flujo. 'SUCCEEDED' no basta: se revisa la salida (motor, agente, avisos). Sin AWS (boto3 simulado).
Uso: python3 -m unittest backend/api_panel/test_salud.py
"""
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.modules["boto3"] = types.SimpleNamespace(client=lambda *a, **k: None)
for k in ("PARAM_CONFIG", "FLUJO_ARN", "CMDB_ID", "REGLA_NVD", "REGLA_EPSS", "REGLA_OSV", "REGLA_RESUMEN"):
    os.environ.setdefault(k, "x")
import api_sistema as S  # noqa: E402

MOTOR = {"evaluados": 10, "errores": 0, "status": "ok"}


def corrida(estados, **extra):
    o = {"resumen": False, "motor_result": MOTOR, "agente_lista": {"total": len(estados), "omitidos": 0},
         "agente_resultados": [{"hallazgo_id": str(i), "estado": e} for i, e in enumerate(estados)],
         "notif": {"lote": {"total_mensajes": 0}}}
    o.update(extra)
    return o


class Salud(unittest.TestCase):
    def test_completa(self):
        r = S._resumen_ejecucion("SUCCEEDED", corrida(["reutilizado"] * 9 + ["asesorado"]), "")
        self.assertEqual((r["integracion"], r["motivos"]), ("completa", []))
        self.assertEqual(r["agente"]["por_estado"], {"reutilizado": 9, "asesorado": 1})

    def test_succeeded_con_caso_sin_asesoria_es_parcial(self):     # caso real: 27-nov 06:15
        r = S._resumen_ejecucion("SUCCEEDED", corrida(["asesorado"] * 9 + ["sin_asesoria"]), "")
        self.assertEqual(r["integracion"], "parcial")
        self.assertIn("1 caso(s) sin asesoria valida", r["motivos"])

    def test_agente_no_disponible_es_parcial(self):
        o = corrida([], agente_advertencia={"estado": "parcial"})
        self.assertEqual(S._resumen_ejecucion("SUCCEEDED", o, "")["integracion"], "parcial")

    def test_motor_con_errores_es_parcial(self):
        o = corrida(["asesorado"], motor_result={"evaluados": 10, "errores": 2, "status": "ok"})
        self.assertEqual(S._resumen_ejecucion("SUCCEEDED", o, "")["integracion"], "parcial")

    def test_aviso_fallido_es_parcial(self):
        o = {"resumen": True, "notif": {"lote": {"total_mensajes": 1}}, "registro": {"registro": {"enviadas": 0, "fallidas": 1}}}
        r = S._resumen_ejecucion("SUCCEEDED", o, "")
        self.assertEqual((r["tipo"], r["integracion"]), ("resumen", "parcial"))

    def test_resumen_sin_motor_ni_agente_completo(self):
        o = {"resumen": True, "notif": {"lote": {"total_mensajes": 1}}, "registro": {"registro": {"enviadas": 1, "fallidas": 0}}}
        r = S._resumen_ejecucion("SUCCEEDED", o, "")
        self.assertEqual(r["integracion"], "completa")
        self.assertIsNone(r["motor"])
        self.assertIsNone(r["agente"])

    def test_fallida_lleva_el_error(self):
        r = S._resumen_ejecucion("FAILED", None, "CorridaOEvaluacionInconsistente: No coincide la corrida")
        self.assertEqual(r["integracion"], "fallida")
        self.assertTrue(r["motivos"][0].startswith("CorridaOEvaluacionInconsistente"))

    def test_estado_hostil_del_agente_se_normaliza(self):
        r = S._resumen_ejecucion("SUCCEEDED", corrida(["<script>"]), "")
        self.assertEqual(r["agente"]["por_estado"], {"otro": 1})
        self.assertEqual(r["integracion"], "parcial")


if __name__ == "__main__":
    unittest.main()
