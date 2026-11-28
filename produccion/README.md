# produccion/ — código de las Lambdas que corren fuera del stack

Copia **exacta** del código desplegado el 28-nov-2026, obtenida en solo lectura (`aws lambda get-function`).
Estas Lambdas las invoca `lti-flujo-diario`, pero no las crea `infra/plantilla-aws.yaml`, y su código no estaba
en el repo (ver `docs/auditoria-p0-1-despliegue.md`). Desde ahora este directorio es su **fuente de verdad**.

| Carpeta | Lambda(s) | Paso del flujo |
|---|---|---|
| `lti-carga-vulnerabilidades-v2/` | `lti-carga-vulnerabilidades-v2` y `lti-cruce-rds-v2` (mismo zip, otro handler) | Carga y Cruce |
| `lti-motor-contextual-shadow/` | `lti-motor-contextual-shadow` | MotorContextual (sombra) |
| `lti-notificador-rds/` | `lti-notificador-rds` | Preparar y registrar avisos de Slack |
| `lti-notificador-slack/` | `lti-notificador-slack` | Enviar a Slack (también alertas de EventBridge) |

Hash, fecha, handler, runtime y rol de cada función: `MANIFIESTO.json`.

**Qué NO se copió**
- Librerías de terceros empaquetadas (`pg8000`, `scramp`, `asn1crypto`, `dateutil`, `six`): salen de `lambdas/requisitos.txt`.
- Certificados `global-bundle.pem` / `rds-ca-bundle.pem`: son idénticos a `backend/api_panel/rds-ca-bundle.pem`.
- `activos_v3.csv` del zip `-v2`: es inventario, no código, y difiere de `datos/activos.csv`. Pendiente de reconciliar.
- Variables de entorno y secretos: viven en la configuración de la Lambda y en Secrets Manager.

**Notas sobre `lti-carga-vulnerabilidades-v2/`**
- `lambda_handlers.py`, `rds_cruce.py`, `rds_cargar_vulnerabilidades.py` y `lti_db.py` son **más nuevos** que `lambdas/`:
  tienen trazabilidad de corrida (`--corrida-id`, solo corridas `exito`) y no permiten TLS desactivado en Lambda.
  `lambdas/` aún no los incorpora. Reconciliar sin romper `migrar.sh`, que usa `--ca-bundle`/`--sin-verificar-hostname`.
- `api_datos.py` y `api_sistema.py` son copias viejas (repo `0a3373e`/`acff883`, 18-nov) que esta función no usa.

**Cómo desplegar un cambio aquí:** todavía no hay script. Comparar primero el `CodeSha256` vivo con `MANIFIESTO.json`:
si difiere, alguien la cambió por fuera y hay que traer esa versión antes de desplegar encima.
