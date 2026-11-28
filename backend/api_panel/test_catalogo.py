"""Catalogo analitico (/api/catalogo) y reutilizacion de asesorias. Sin base de datos ni AWS: _q y S3 se sustituyen.
Uso: python3 -m unittest backend/api_panel/test_catalogo.py
"""
import datetime
import io
import json
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.modules.setdefault("lti_db", types.SimpleNamespace(TENANT_LYFT="11111111-1111-1111-1111-111111111111"))
import api_datos as A  # noqa: E402

T = A.TENANT
C_NUEVA, C_ORIG = "d4b97859-f9eb-4db2-8570-4581dbd27f40", "3eb7df2c-2bcd-4d82-8b42-5fc4c650314e"
H1, H2, H3 = ("aaaaaaaa-0000-4000-8000-00000000000" + str(i) for i in (1, 2, 3))
HOY = datetime.datetime(2026, 11, 28, 18, 0, tzinfo=datetime.timezone.utc)


def clave(corrida, hid):
    return f"agente/{T}/{corrida}/{hid}-0123456789abcdef.json"


def doc(hid, final, corrida, reutilizada=None, aplic="candidate", adv=("KEV_NO_VERIFICADO", "EXPOSICION_SIN_EVIDENCIA")):
    d = {"tenant_id": T, "hallazgo_id": hid, "corrida_id": corrida, "estado": "aceptada", "guard_version": "output-guard-v2.1",
         "prioridad": {"fuente": "motor", "final": final, "base": final, "piso": None, "tipo": "investigacion"},
         "recomendacion": {"efectiva": "mantener"}, "revision": {"requerida": True, "motivos": ["kev_no_verificado"]},
         "propuesta_para_dueno": {"condicion": "condicionada_a_confirmar_aplicabilidad", "estado": "pendiente_aprobacion_dueno"},
         "salida_validada": {"datos_a_verificar": [{"ruta_campo": "x", "motivo": "y"}]},
         "entrada": {"evaluacion_determinista": {"estado_aplicabilidad": aplic, "advertencias": list(adv)},
                     "trazabilidad": {"motor_version": "risk-engine-aws-v1.3.3"}}}
    if reutilizada:
        d["reutilizada"] = reutilizada
    return d


class S3Falso:
    def __init__(self, objetos):
        self.o = objetos                                   # {clave: dict}

    def list_objects_v2(self, **kw):
        return {"Contents": [{"Key": k, "LastModified": HOY, "Size": 100} for k in self.o if k.startswith(kw["Prefix"])]}

    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(json.dumps(self.o[Key]).encode())}


def fila(hid, prio, cve="CVE-2026-0001"):
    return {"id": hid, "cve": cve, "activo_codigo": "envoy", "activo": "Envoy", "criticidad": 5, "ambiente": "produccion",
            "expuesto_internet": True, "estado": "pendiente_aprobacion_dueno", "prioridad_oficial": prio,
            "puntaje_riesgo": 50, "en_kev": True, "epss": 0.4, "fecha_limite": None, "detectado_en": HOY,
            "no_aplica": False, "dominio_negocio": "Movilidad", "dueno": "Ana", "cvss": 9.8}


class Reutilizacion(unittest.TestCase):
    def test_misma_corrida(self):
        self.assertTrue(A._corrida_coherente(doc(H1, 1, C_NUEVA), C_NUEVA, H1))

    def test_reutilizada_valida(self):
        d = doc(H1, 1, C_ORIG, reutilizada={"corrida_id": C_NUEVA, "de": clave(C_ORIG, H1)})
        self.assertTrue(A._corrida_coherente(d, C_NUEVA, H1))

    def test_reutilizada_de_otro_hallazgo_se_rechaza(self):
        d = doc(H1, 1, C_ORIG, reutilizada={"corrida_id": C_NUEVA, "de": clave(C_ORIG, H2)})
        self.assertFalse(A._corrida_coherente(d, C_NUEVA, H1))

    def test_reutilizada_de_otro_tenant_se_rechaza(self):
        de = clave(C_ORIG, H1).replace(T, "22222222-2222-2222-2222-222222222222")
        self.assertFalse(A._corrida_coherente(doc(H1, 1, C_ORIG, reutilizada={"corrida_id": C_NUEVA, "de": de}), C_NUEVA, H1))

    def test_corrida_distinta_sin_reutilizada_se_rechaza(self):
        self.assertFalse(A._corrida_coherente(doc(H1, 1, C_ORIG), C_NUEVA, H1))


class Catalogo(unittest.TestCase):
    def correr(self, filas, objetos, bucket="b"):
        q0, s0, b0 = A._q, A._S3, os.environ.get("BUCKET_CURADA")
        A._q, A._S3 = (lambda con, sql, **kw: filas), S3Falso(objetos)
        os.environ["BUCKET_CURADA"] = bucket
        try:
            return json.loads(json.dumps(A.catalogo(None, {}), default=A._json))
        finally:
            A._q, A._S3 = q0, s0
            os.environ.pop("BUCKET_CURADA") if b0 is None else os.environ.__setitem__("BUCKET_CURADA", b0)

    def test_union_por_hallazgo_y_tres_autoridades(self):
        objs = {clave(C_NUEVA, H1): doc(H1, 1, C_NUEVA),
                clave(C_NUEVA, H2): doc(H2, 3, C_ORIG, reutilizada={"corrida_id": C_NUEVA, "de": clave(C_ORIG, H2)})}
        r = self.correr([fila(H1, 1), fila(H2, 2), fila(H3, None)], objs)
        it = {x["id"]: x for x in r["items"]}
        self.assertEqual(r["meta"]["unidad"], "hallazgo")
        self.assertEqual((r["meta"]["total"], r["meta"]["con_motor"], r["meta"]["sin_motor"]), (3, 2, 1))
        self.assertEqual(it[H1]["cambio"], "igual")
        self.assertEqual(it[H2]["cambio"], "baja")                    # P2 oficial -> P3 motor: menor urgencia
        self.assertTrue(it[H2]["agente"]["reutilizada"])
        self.assertEqual(it[H2]["prioridad_oficial"], 2)              # el motor no reescribe la oficial
        self.assertIsNone(it[H3]["prioridad_oficial"])                # NULL se conserva: no es P4
        self.assertIsNone(it[H3]["motor"])
        self.assertIsNone(it[H3]["evidencia"])                        # sin documento: sin evaluacion, no "verificada"
        self.assertIsNone(it[H3]["cambio"])

    def test_evidencia_por_dimension(self):
        r = self.correr([fila(H1, 1)], {clave(C_NUEVA, H1): doc(H1, 1, C_NUEVA)})
        ev = r["items"][0]["evidencia"]
        self.assertEqual(ev["kev"], "sin_verificar")
        self.assertEqual(ev["exposicion"], "sin_verificar")
        self.assertEqual(ev["inventario"], "sin_advertencia")         # no reportada, NO "verificada"
        self.assertEqual(ev["aplicabilidad"], "sin_confirmar")

    def test_documento_no_aceptado_por_guard_se_ignora(self):
        d = doc(H1, 1, C_NUEVA)
        d["estado"] = "rechazada"
        r = self.correr([fila(H1, 2)], {clave(C_NUEVA, H1): d})
        self.assertIsNone(r["items"][0]["motor"])
        self.assertIsNone(r["items"][0]["agente"])

    def test_sin_bucket_sale_solo_lo_oficial_con_aviso(self):
        q0 = A._q
        A._q = lambda con, sql, **kw: [fila(H1, 1)]
        b0 = os.environ.pop("BUCKET_CURADA", None)
        try:
            r = A.catalogo(None, {})
        finally:
            A._q = q0
            if b0 is not None:
                os.environ["BUCKET_CURADA"] = b0
        self.assertIsNotNone(r["meta"]["agente_error"])
        self.assertIsNone(r["items"][0]["motor"])

    def test_texto_hostil_en_codigos_se_descarta(self):
        d = doc(H1, 1, C_NUEVA, aplic="<img src=x onerror=alert(1)>", adv=("KEV_NO_VERIFICADO", "<script>"))
        r = self.correr([fila(H1, 1)], {clave(C_NUEVA, H1): d})
        x = r["items"][0]
        self.assertIsNone(x["motor"]["aplicabilidad"])
        self.assertEqual(x["evidencia"]["aplicabilidad"], "desconocida")


class ValoracionYAcciones(unittest.TestCase):
    def test_pi_condicionada_no_se_devuelve(self):
        v = A._valoracion({"probabilidad": 3, "impacto": 3, "condicion": "condicionada_a_confirmar_aplicabilidad"}, "sin_confirmar")
        self.assertEqual((v["estado"], v["p"], v["i"]), ("condicionada", None, None))

    def test_pi_con_aplicabilidad_confirmada_y_sin_condicion_es_valida(self):
        v = A._valoracion({"probabilidad": 2, "impacto": 3, "condicion": None}, "confirmada")
        self.assertEqual((v["estado"], v["p"], v["i"]), ("valida", 2, 3))

    def test_confirmada_pero_condicionada_sigue_fuera(self):
        v = A._valoracion({"probabilidad": 2, "impacto": 3, "condicion": "condicionada_a_evidencia"}, "confirmada")
        self.assertEqual(v["estado"], "condicionada")

    def test_sin_pi_o_fuera_de_rango(self):
        self.assertEqual(A._valoracion({"probabilidad": 4, "impacto": 3}, "confirmada")["estado"], "sin_valoracion")
        self.assertEqual(A._valoracion({}, "confirmada")["estado"], "sin_valoracion")

    def test_acciones_cuenta_acciones_por_tipo(self):
        c = A._por_tipo([{"tipo": "verificacion"}, {"tipo": "verificacion"}, {"tipo": "contencion"}, {"tipo": "<x>"}, "texto"])
        self.assertEqual(c, {"verificacion": 2, "contencion": 1})


if __name__ == "__main__":
    unittest.main()
