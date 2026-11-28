# P0.1 — Inventario del despliegue vs repositorio

**Corte:** 28-nov-2026 · cuenta `208805233219`, `us-east-2`, stack `lti-prototipo` · repo `main` @ `2a8af1d`
**Método:** solo lectura (describe/get/list, `detect-stack-drift`, descarga del código de las Lambdas para leerlo, sin ejecutarlo).
**Etiquetas:** VERIFICADO EN AWS · COMPROBADO EN CÓDIGO · PENDIENTE DE VERIFICAR.

## 1. Resumen

- La **plantilla desplegada es idéntica** a `infra/plantilla-aws.yaml` (solo difiere un salto de línea final). La detección de deriva marca **1 recurso**, y la diferencia es solo de forma (ver §3).
- Lo que está **dentro del repo** coincide con lo desplegado: el paquete del núcleo (v22), el agente asesor (a2-1, prompt v2.8) y el frontend publicado.
- **5 Lambdas del flujo diario corren código que no está en el repo**, o que en el repo está desactualizado: carga y cruce `-v2`, el motor contextual y los dos notificadores. Es la discrepancia principal.
- **Los avisos reales de Slack no usan `api_datos.alerta`/`resumen_diario`**: los arma `lti-notificador-rds`. La corrección P0.4 de `8dac303` (v22) está en código que el flujo no invoca.

## 2. Matriz repo → recurso activo

| Componente | Recurso activo | Versión / hash | Fuente en repo | Estado |
|---|---|---|---|---|
| Plantilla IaC | stack `lti-prototipo` | `UPDATE_COMPLETE` 28-nov | `infra/plantilla-aws.yaml` | Igual · VERIFICADO EN AWS |
| Núcleo (normalización, API datos, API sistema) | `lti-normalizacion-curada`, `lti-api-datos`, `lti-api-sistema` | v22 `wy619v2m…EG0=` | `backend/api_panel/*`, `lambdas/*` (zip armado con `armar_paquete_*.sh`) | Igual · VERIFICADO EN AWS |
| Conectores NVD/KEV, EPSS, OSV | `lti-conector-*` | inline en plantilla | `infra/plantilla-aws.yaml` | Sin deriva · VERIFICADO EN AWS |
| Agente asesor | `lti-agente-asesor` | `VersionAgente=a2-1`, `PROMPT_ARCHIVO=sistema_v2_8.md` | `agente/lambda/` | 6 módulos y 5 prompts iguales · VERIFICADO EN AWS |
| Respaldo diario, alerta IAM | `lti-respaldo-diario`, `lti-alerta-iam-trail` | inline | plantilla | Sin deriva · VERIFICADO EN AWS |
| Step Functions | `lti-flujo-diario` (25 estados) | definición sin cambios tras desplegar v22 | plantilla | IN_SYNC · VERIFICADO EN AWS |
| Frontend | `index.html` en BucketFront (28-nov 12:33) | — | `frontend/index.html` | Byte a byte igual · VERIFICADO EN AWS |
| Config. del panel | `config.js` en BucketFront | región, user pool y client de Cognito (no `null`: no cae en modo de configuración) | lo genera `subir_panel.sh` | Correcto · VERIFICADO EN AWS |
| API Gateway (rutas, authorizer) | `ApiPanel` | — | plantilla | Sin deriva salvo log de etapa · VERIFICADO EN AWS |
| Vistas P0.3 | `v_hallazgos_tablero`, `v_lista_oficial` | filtro `ejecucion_id IS NULL` presente | `bd/api.sql` | Igual · VERIFICADO EN AWS (`diagnostico.sh`) |
| **Carga** | `lti-carga-vulnerabilidades-v2` (fuera del stack) | `vlDI+Wf5…` · 19-nov | `lambdas/*` **desactualizado** | DISTINTO · ver §4.1 |
| **Cruce** | `lti-cruce-rds-v2` (fuera del stack) | mismo zip que carga-v2 | `lambdas/rds_cruce.py` **desactualizado** | DISTINTO · ver §4.1 |
| **Motor contextual** | `lti-motor-contextual-shadow` (fuera del stack; su propio secret `lti/motor-shadow/postgres`, salida a `lti-motor-shadow-…`) | `tEil4Llm…` · 22-nov · contrato v1.3.3, núcleo v1.3.0 (ver §5) | **no está en el repo** (solo `agente/insumos/motor-v1.3.3.json`) | Sin fuente |
| **Notificador RDS** | `lti-notificador-rds` (fuera del stack) | `aLWQN2/O…` · 23-nov | **no está en el repo** | Sin fuente · ver §4.2 |
| **Notificador Slack** | `lti-notificador-slack` (fuera del stack; también destino de 2 reglas EventBridge) | `ds6/LIEO…` · 20-nov | **no está en el repo** | Sin fuente |
| Pruebas sombra | `lti-carga-vulnerabilidades-shadow-test`, `lti-cruce-rds-shadow-test` | mismo zip que `-v2` | — | Sin uso en el flujo · limpieza |
| Feed externo | `Iti-Martin` (fuera del stack, sin disparadores) | python3.15 · 19-nov | **no está en el repo** | Ver §4.3 |

Lambdas que invoca `lti-flujo-diario` (VERIFICADO EN AWS): conectores ×3 → normalización → **carga-v2** → **cruce-v2** → api-datos (`snapshot`) → **motor-contextual-shadow** → agente-asesor (listar/asesorar) → **notificador-rds** (preparar/registrar) → **notificador-slack** (enviar).
`lti-api-datos` solo recibe `{"accion":"snapshot"}`; **nada** le envía `alerta` ni `resumen`.

## 3. Deriva del stack

| Recurso | Propiedad | Esperado | Real | Lectura |
|---|---|---|---|---|
| `EtapaApiPanel` | `AccessLogSettings/DestinationArn` | `…:log-group:/lti/api-panel/acceso:*` | `…:log-group:/lti/api-panel/acceso` | Mismo log group; solo cambia el sufijo `:*`. Benigno |

## 4. Hallazgos

### 4.1 Carga y cruce de producción (`-v2`) no están en el repo — **P0**
COMPROBADO EN CÓDIGO (código descargado de la Lambda vs `lambdas/`). Diferencias:
- `rds_cruce.py`: exige `--corrida-id` y solo acepta corridas con `resultado = 'exito'`, en vez de tomar la última corrida. Devuelve el `corrida_id`.
- `lambda_handlers.py`: con `LTI_SIN_SSL` lanza un error (en Lambda no se permite TLS desactivado); recibe `manifest` y `sfn_ejecucion_arn`.
- `lti_db.py`: CA fija `global-bundle.pem` empaquetada; verifica CA y hostname.
- El INSERT en `evaluaciones` sigue con `ejecucion_id` NULL: **compatible con P0.3**.

**Riesgo:** quien reconstruya desde el repo (`armar_paquete_*.sh`, `rds_cruce.py`) desplegaría una versión anterior que no tiene esa trazabilidad de corrida.
**Corrección mínima:** importar el código `-v2` al repo como fuente de verdad (rama propia, revisión del equipo dueño). No requiere desplegar.

### 4.2 Slack real: el notificador no está en el repo y omite los nulos sin avisar — **P0.4 residual**
COMPROBADO EN CÓDIGO (`lti-notificador-rds`: `consultas.py`, `mensajes.py`):
- Todas las consultas filtran `prioridad_final IS NOT NULL`. No convierte nulos en P4, pero **los excluye en silencio**: `PANORAMA.total` y el texto "N abiertos" no cuentan los hallazgos sin prioridad, y no hay ninguna línea que diga "sin prioridad".
- `mensajes._conteo_niveles` convierte a P4 cualquier valor fuera de 1–4 (`else 4`). Hoy no se activa por el filtro anterior, pero es la imputación que prohíbe P0.4.
- Lee `v_hallazgos_tablero`, así que la migración P0.3 sí le aplica.

Hoy hay 0 hallazgos abiertos sin prioridad (VERIFICADO EN AWS), así que no hay impacto actual.
**Corrección mínima:** traer el código al repo, añadir `sin_prioridad` a `PANORAMA` y al encabezado, y quitar el `else 4`. Probar con la misma batería que `backend/api_panel/test_alertas_sin_prioridad.py`.
**Sobre `api_datos.alerta`/`resumen_diario`:** ningún flujo los invoca, así que es código muerto. Hay dos opciones: retirarlo, o dejarlo documentado como respaldo. La corrección de `8dac303` es correcta, pero no cambia ningún mensaje real.

### 4.3 `Iti-Martin`: feed por HTTP sin TLS hacia el bucket raw — **P1 (latente)**
COMPROBADO EN CÓDIGO: descarga `http://martinmolina.com.mx/concentracion/lyft-threat-feed.xml` (HTTP plano) y escribe en `RAW_BUCKET` con el rol `RolConector`. No tiene disparadores, URL de función ni política de invocación: hoy solo corre a mano.
**Riesgo:** cualquiera en la ruta de red puede alterar el contenido del feed (integridad) y meter datos en la capa raw. Además corre fuera del stack, con un runtime distinto al resto (python3.15).
**Corrección mínima:** confirmar con su dueño si sigue en uso. Si sí: HTTPS, validación del XML y llevarla al repo o a la plantilla. Si no: retirarla.

### 4.4 Limpieza — **P2**
- `lti-*-shadow-test`: mismo código que `-v2`, y el flujo no las invoca.
- `paquetes/` tiene v6–v22 locales (ignorados por git). La reversión del núcleo es v21 en S3.

## 5. Pendiente de verificar

| Qué | Prueba exacta |
|---|---|
| Resto de objetos SQL (vistas, funciones, políticas RLS, GRANT) vs `bd/*.sql` | Extender `diagnostico_tenant.py` con `pg_get_viewdef`/`pg_policies`/`information_schema.role_table_grants` y comparar contra el repo |
| Cognito (clientes, flujos OAuth, MFA) y authorizer JWT | `cognito-idp describe-user-pool(-client)` vs plantilla (la deriva no ve los valores de los parámetros) |
| IAM de las Lambdas fuera del stack (mínimo privilegio) | `iam get-role-policy/list-attached-role-policies` para los roles de `-v2`, motor y notificadores |
| Motor contextual: ¿el núcleo de cálculo es v1.3.3? | El contrato de salida declara `risk-engine-aws-v1.3.3` (`integration/lambda_handler.py:31`), pero el núcleo `lyft_risk_engine/core.py:16` dice `risk-engine-v1.3.0-aws-rds-unified`. Confirmar con el equipo del motor si es solo una etiqueta sin actualizar o si de verdad el cálculo es v1.3.0 |

## 6. Siguiente paso propuesto

1. Importar al repo, en una rama, el código vivo de `-v2`, del motor y de los notificadores (descargado en solo lectura). Pasa a ser la fuente de verdad, sin desplegar nada.
2. Aplicar ahí la corrección P0.4 del notificador real (§4.2), con pruebas.
3. Decidir con su dueño qué hacer con `Iti-Martin` y con las `-shadow-test`.
