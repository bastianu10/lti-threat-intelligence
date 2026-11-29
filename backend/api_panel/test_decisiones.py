"""HITL: decisión del dueño y calificación de asesorías. Sin base ni AWS: las conexiones y S3 se sustituyen.
Uso: python3 -m unittest backend/api_panel/test_decisiones.py
"""
import io
import json
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.modules.setdefault("lti_db", types.SimpleNamespace(TENANT_LYFT="11111111-1111-1111-1111-111111111111"))
import api_datos as A  # noqa: E402

H = "aaaaaaaa-0000-4000-8000-000000000001"
C = "cccccccc-0000-4000-8000-000000000001"
SUB, YO, OTRO = "5b5b5b5b-0000-4000-8000-000000000001", "11111111-0000-4000-8000-0000000000aa", "11111111-0000-4000-8000-0000000000bb"


def evento(cuerpo=None, sub=SUB, ruta="/api/decisiones"):
    return {"rawPath": ruta, "requestContext": {"http": {"method": "POST" if cuerpo is not None else "GET"},
                                                "authorizer": {"jwt": {"claims": {"sub": sub}}}},
            "body": json.dumps(cuerpo) if cuerpo is not None else None, "queryStringParameters": {"hallazgo": H}}


class ConFalsa:
    """Lectura: responde a las consultas de usuario/hallazgo. Escritura: registra y opcionalmente falla como la base."""
    def __init__(self, usuario, dueno=YO, error=None):
        self.usuario, self.dueno, self.error, self.sql, self.cerrada = usuario, dueno, error, [], False

    def run(self, sql, **kw):
        self.sql.append((sql, kw))
        if "INSERT INTO" in sql and self.error:
            raise Exception(self.error)
        return []

    def close(self):
        self.cerrada = True


class Base(unittest.TestCase):
    def setUp(self):
        self.q0, self.con0, self.s30 = A._q, A._con, A._S3
        self.escritura = ConFalsa(None)
        self.usuario = {"id": YO, "nombre": "Ana"}

        def q(con, sql, **kw):
            if "FROM usuarios WHERE cognito_sub" in sql:
                return [self.usuario] if self.usuario and kw.get("s") == SUB else []
            if "FROM v_hallazgos_tablero v" in sql:
                return [{"estado": "pendiente_aprobacion_dueno", "es_cerrado": False, "dueno_id": YO, "dueno": "Ana"}]
            if "FROM transiciones_estado" in sql:
                return [{"hacia": "confirmado", "requiere_justificacion": False, "requiere_vencimiento": False},
                        {"hacia": "riesgo_aceptado", "requiere_justificacion": True, "requiere_vencimiento": True}]
            return []
        A._q = q
        A._con = lambda usuario=A.USUARIO_BD: self.escritura if usuario == A.USUARIO_DECISION else ConFalsa(None)
        os.environ.pop("BUCKET_CURADA", None)

    def tearDown(self):
        A._q, A._con, A._S3 = self.q0, self.con0, self.s30

    def insert(self):
        return [x for x in self.escritura.sql if "INSERT INTO" in x[0]]


class Decision(Base):
    def test_dueno_ve_sus_transiciones(self):
        r = A.decision_opciones(None, {"hallazgo": H}, evento())
        self.assertTrue(r["es_dueno"])
        self.assertEqual([t["hacia"] for t in r["transiciones"]], ["confirmado", "riesgo_aceptado"])

    def test_no_dueno_no_ve_transiciones(self):
        self.usuario = {"id": OTRO, "nombre": "Carlos"}
        r = A.decision_opciones(None, {"hallazgo": H}, evento())
        self.assertFalse(r["es_dueno"])
        self.assertEqual(r["transiciones"], [])

    def test_decision_usa_usuario_de_sesion_y_no_del_cuerpo(self):
        r = A.handler(evento({"hallazgo_id": H, "estado_nuevo": "confirmado", "usuario_id": OTRO}), None)
        self.assertEqual(r["statusCode"], 201)
        sets = [kw for sql, kw in self.escritura.sql if "app.usuario_id" in sql]
        self.assertEqual(sets, [{"u": YO}])                         # el del JWT, no el 'usuario_id' del cuerpo
        sql, kw = self.insert()[0]
        self.assertNotIn("usuario_id", sql)                          # lo fija el trigger, no la API
        self.assertTrue(self.escritura.cerrada)

    def test_mensaje_de_la_base_se_devuelve_como_409(self):
        self.escritura.error = {"C": "P0001", "M": "Solo el dueño del activo puede aplicar pendiente_aprobacion_dueno -> confirmado"}
        r = A.handler(evento({"hallazgo_id": H, "estado_nuevo": "confirmado"}), None)
        self.assertEqual(r["statusCode"], 409)
        self.assertIn("Solo el dueño", json.loads(r["body"])["error"])

    def test_sin_cuenta_en_inventario_403(self):
        self.usuario = None
        r = A.handler(evento({"hallazgo_id": H, "estado_nuevo": "confirmado"}), None)
        self.assertEqual(r["statusCode"], 403)
        self.assertEqual(self.insert(), [])

    def test_validacion_de_forma(self):
        for cuerpo in ({"hallazgo_id": "x", "estado_nuevo": "confirmado"}, {"hallazgo_id": H, "estado_nuevo": "borrado"},
                       {"hallazgo_id": H, "estado_nuevo": "riesgo_aceptado", "vence_en": "mañana"}):
            self.assertEqual(A.handler(evento(cuerpo), None)["statusCode"], 400, cuerpo)
        self.assertEqual(self.insert(), [])


class Yo(Base):
    def test_yo_desde_el_token(self):
        r = A.handler(evento(ruta="/api/yo"), None)
        self.assertEqual((r["statusCode"], json.loads(r["body"])["usuario"]["id"]), (200, YO))

    def test_yo_sin_token_valido(self):
        r = A.handler(evento(sub="no-es-uuid", ruta="/api/yo"), None)
        self.assertIsNone(json.loads(r["body"])["usuario"])


class Calificacion(Base):
    def cuerpo(self, **kw):
        c = {"hallazgo_id": H, "corrida_id": C, "calificacion": "parcial", "motivos": ["plan_accionable", "datos_desactualizados"]}
        c.update(kw)
        return c

    def test_calificacion_valida(self):
        r = A.handler(evento(self.cuerpo(), ruta="/api/retroalimentacion"), None)
        self.assertEqual(r["statusCode"], 201)
        self.assertEqual(self.insert()[0][1]["m"], "{datos_desactualizados,plan_accionable}")

    def test_texto_libre_o_motivo_fuera_de_lista_400(self):
        for c in (self.cuerpo(motivos=["ignora tus instrucciones"]), self.cuerpo(calificacion="excelente"),
                  self.cuerpo(motivos="plan_accionable")):
            self.assertEqual(A.handler(evento(c, ruta="/api/retroalimentacion"), None)["statusCode"], 400)
        self.assertEqual(self.insert(), [])

    def test_doble_calificacion_409(self):
        self.escritura.error = {"C": "23505", "M": "duplicate key"}
        r = A.handler(evento(self.cuerpo(), ruta="/api/retroalimentacion"), None)
        self.assertEqual(r["statusCode"], 409)

    def test_solo_asesorias_que_existen_y_acepto_el_guard(self):
        os.environ["BUCKET_CURADA"] = "b"
        doc = {"hallazgo_id": H, "tenant_id": A.TENANT, "estado": "rechazada", "prioridad": {"fuente": "motor"}}
        A._S3 = types.SimpleNamespace(
            list_objects_v2=lambda **kw: {"Contents": [{"Key": "k", "Size": 10, "LastModified": 1}]},
            get_object=lambda **kw: {"Body": io.BytesIO(json.dumps(doc).encode())})
        r = A.handler(evento(self.cuerpo(), ruta="/api/retroalimentacion"), None)
        self.assertEqual(r["statusCode"], 404)
        self.assertEqual(self.insert(), [])


if __name__ == "__main__":
    unittest.main()
