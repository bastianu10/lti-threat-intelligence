"""
Puntos de entrada de las Lambdas del nucleo. Reutilizan exactamente los mismos scripts que se corren a mano
(rds_cargar_vulnerabilidades.py y rds_cruce.py); la configuracion llega por variables de entorno.

  normalizacion          : lee lo CRUDO de S3 Raw y escribe la instantanea CURADA en S3 Curada (no toca la base)
  carga_vulnerabilidades : lee la instantanea curada mas reciente y llena el catalogo de la base
  cruce                  : cruza el inventario contra el catalogo y crea hallazgos y evaluaciones

El evento admite {"argv_extra": [...]} para pasar opciones adicionales a mano (pruebas, recargas puntuales).
"""
import contextlib
import io
import os
import sys

AQUI = os.path.dirname(os.path.abspath(__file__))


class _Tee:
    def __init__(self, *flujos):
        self.flujos = flujos

    def write(self, s):
        for f in self.flujos:
            f.write(s)
        return len(s)

    def flush(self):
        for f in self.flujos:
            f.flush()


def _base():
    argv = ["--host", os.environ["DB_HOST"], "--password", os.environ["DB_PASSWORD"]]
    if os.environ.get("LTI_SIN_SSL"):
        raise RuntimeError(
            "No se permite desactivar TLS en Lambda"
        )
    return argv


def _correr(modulo, argv):
    """Ejecuta main() del script con esos argumentos; lo que imprime va a CloudWatch y se devuelve."""
    buf, antes = io.StringIO(), sys.argv
    resultado = None
    sys.argv = ["lambda"] + argv
    try:
        with contextlib.redirect_stdout(_Tee(sys.__stdout__, buf)):
            resultado = modulo.main()
    except SystemExit as e:                                  # los scripts usan sys.exit("mensaje") para avisar
        if e.code not in (0, None):
            raise RuntimeError(f"{modulo.__name__}: {e.code}")
    finally:
        sys.argv = antes
    respuesta = {"salida": buf.getvalue()[-3000:]}
    if resultado is not None:
        respuesta["corrida_id"] = str(resultado)
    return respuesta


def normalizacion(event, context):
    import normalizacion_lti as m
    resumen = m.ejecutar_s3(os.environ["RAW_BUCKET"], os.environ["CURADA_BUCKET"])
    print(resumen)
    return resumen


def carga_vulnerabilidades(event, context):
    import rds_cargar_vulnerabilidades as m
    evento = event or {}
    manifest = evento.get("manifest")
    arn = evento.get("sfn_ejecucion_arn")
    if not isinstance(manifest, str) or not manifest:
        raise ValueError("Carga requiere manifest explicito")
    if not isinstance(arn, str) or not arn.startswith("arn:aws:states:"):
        raise ValueError("Carga requiere ARN real de Step Functions")
    argv = _base() + ["--inventario", os.path.join(AQUI, "activos_v3.csv")]
    argv += ["--bucket-curada", os.environ["BUCKET_CURADA"]]
    argv += ["--manifest-key", manifest, "--sfn-ejecucion-arn", arn]
    return _correr(m, argv)


def cruce(event, context):
    import rds_cruce as m
    evento = event or {}
    corrida_id = evento.get("corrida_id")
    if not isinstance(corrida_id, str) or not corrida_id:
        raise ValueError("Cruce requiere corrida_id explicito")
    return _correr(m, _base() + ["--corrida-id", corrida_id])
