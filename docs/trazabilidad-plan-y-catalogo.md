# Trazabilidad: plan de mejoras y catálogo de 19 visualizaciones

**Corte:** 29-nov-2026 · `main` = producción (núcleo **v25**, panel publicado, `lti-notificador-rds` `9U44OB…`).
**Fuentes:** `LTI_Plan_Mejoras_y_Prompt_Auditoria_Integral.md` y `LTI_Catalogo_19_Visualizaciones_Dashboard.md`.
**Evidencia:** COMPROBADO EN CÓDIGO · PRUEBA (automática, en el repo) · VERIFICADO EN AWS (solo lectura) · PENDIENTE.

Cómo correr las pruebas: `python3 -m unittest backend/api_panel/test_*.py`,
`python3 -m unittest discover -s produccion/lti-notificador-rds -p 'test_*.py'`,
`node frontend/pruebas/probar_catalogo.js frontend/index.html` y `node frontend/pruebas/probar_panel_4etapas.js frontend/index.html`
(las dos de Node necesitan `jsdom`). `python3 scripts/csp_hash.py frontend/index.html` comprueba la CSP.

## 1. Plan de mejoras (P0)

| Requisito | Dónde | Prueba | Evidencia en AWS | Estado |
|---|---|---|---|---|
| P0.1 Inventario despliegue vs repo | `docs/auditoria-p0-1-despliegue.md`, `produccion/`, `MANIFIESTO.json` | — | Plantilla idéntica; deriva solo de forma; 5 Lambdas fuera del stack importadas | Hecho |
| P0.2 TLS con CA y hostname | `backend/api_panel/api_datos.py` (`_con`), `lambdas/lti_db.py` | — | `rds.force_ssl=1`; el túnel solo omite el hostname con la CA verificada | Hecho (previo) |
| P0.3 La prioridad oficial no la fija el agente | `bd/api.sql` (vistas con `ejecucion_id IS NULL`; `REVOKE` a `ti_output_guard`) | — (SQL, validado con pglast) | `diagnostico.sh`: filtro presente; 0 evaluaciones del agente | Aplicado |
| P0.4 `NULL` no es P4 | `api_datos.py` (`_por_cve`, `_min_nivel`, catálogo); `produccion/lti-notificador-rds/` (`PANORAMA`, `_conteo_niveles`) | `test_reporte_sin_prioridad.py`, `produccion/lti-notificador-rds/test_sin_prioridad.py`, `probar_catalogo.js` §3 | Notificador desplegado; resumen real pendiente de la próxima corrida | Aplicado |
| P0.5 Tenant y privilegios | RLS + `tenant_actual()`; `/api/dependencias` y `/api/asesoria` devuelven 404 fuera del tenant | `test_catalogo.py` (otro tenant/hallazgo → rechazo) | Ningún rol del panel con BYPASSRLS | Hecho |
| P0.6 Sesión y superficie del frontend | `frontend/index.html`: CSP con hash, `esc()` en todo texto externo, demo solo con `?demo` | `probar_catalogo.js` §4 y §6, `probar_panel_4etapas.js` §2 (texto hostil) | Panel publicado = `main` | Hecho |
| P0.7 Contrato y procedencia | `/api/catalogo`: unión por `hallazgo_id`, `_documento_valido`, `_corrida_coherente`, lista blanca | `test_catalogo.py` (reutilización, guard rechazado, códigos hostiles) | 11/13 hallazgos con motor; 0 P/I condicionadas expuestas | Hecho |
| P0.8 Observar ≠ mutar | `bd/api.sql`: `REVOKE INSERT` en `decisiones` y `alertas_enviadas` para `ti_dashboard`; `api_datos` sin acciones de aviso | `test_reporte_sin_prioridad.py` (el handler rechaza `accion=alerta`) | `ti_dashboard` solo escribe `metricas_diarias` | Aplicado |

## 2. Catálogo de visualizaciones

| | Visualización | Dónde en el panel | Datos (API) | Prueba (`probar_catalogo.js`) | Estado |
|---|---|---|---|---|---|
| A | Centro de operaciones | Panel · `a_ctx` | `/api/catalogo` | §1 cifras y enlaces exactos | En producción |
| B | Oficial vs. motor | Panel · `b_dist` | `/api/catalogo` | §1 3/2/4/1 → 3/0/7/0; §3 «Sin dato» aparte | En producción |
| C | Cola de investigación | `#hallazgos` | `/api/catalogo` | §2 12 filtros con su conjunto exacto | En producción |
| D | P×I | Panel · `d_pxi` | `/api/catalogo` (`valoracion`) | §5 no dibuja condicionadas | En producción · hoy 0 válidas, 11 condicionadas |
| E | Matriz de transición | `#transiciones` | `/api/transiciones` | Sin prueba propia de la vista (los mismos 10 casos se comprueban en B); reutilización en `test_catalogo.py` | En producción · 11 comparables |
| F | Reglas del motor | Ficha de asesoría | `/api/asesoria` (`motor_reglas`) | §5 | En producción |
| G | Concentración por activo | Panel · `g_act` | `/api/catalogo` | §5 | En producción |
| H | Dependencias | Ficha de asesoría | `/api/dependencias` | §6 (dos direcciones, 2 saltos, texto hostil) | En producción |
| I | Responsables | Ficha de asesoría | `/api/dependencias` | §6 (roles inexistentes «Sin definir») | En producción |
| J | Comparador de 4 etapas | Ficha de asesoría | `/api/asesoria` | `probar_panel_4etapas.js` | En producción |
| K | Acciones sugeridas | Panel · `k_acc` | `/api/catalogo` (`acciones`) | §5 sin estado acreditado | En producción |
| L | Escenario hipotético | Ficha de asesoría | — | §5 «No disponible» | Sin simulador desplegado |
| M | Flujo por estado | `#tratamiento` | `/api/catalogo` + `/api/bandeja` | §5 sin botones de estado | En producción · hoy 13 pendientes del dueño |
| N | Responsables × carga | `#tratamiento` | `/api/catalogo` | §5 | En producción |
| O | Antigüedad y plazos | `#tratamiento` | `/api/catalogo` + `/api/bandeja` | §5 | Tiempos por etapa no calculables (0 transiciones) |
| P | Agrupación por componente | `#tratamiento` | `/api/catalogo` | §5 | En producción · 2 grupos reales |
| Q | Evidencia | Panel · `q_evid` | `/api/catalogo` (`evidencia`) | §3 «sin evaluación» ≠ «sin advertencia» | En producción |
| R | Cohortes | Panel · `r_hist` | `/api/historial` | §6 historia insuficiente | Historia insuficiente (3 días) |
| S | Salud del flujo | Panel · `s_salud` | `/api/sistema/salud` | `test_salud.py` (SUCCEEDED parcial) | En producción |

## 3. Criterios de aceptación transversales

| Criterio | Cómo se cumple | Prueba |
|---|---|---|
| Ninguna cifra sin unidad, fuente, periodo y denominador | Encabezado de alcance (`catCtx`) y pie de cada widget | §1, §2 |
| Los 10 casos reproducen distribuciones y transiciones | Demo con los 10 casos ficticios | §1 |
| La prueba sintética no se mezcla | Solo en un `<details>` de la ficha, rotulada «no es real» | `probar_panel_4etapas.js` |
| Asesoría ≠ aprobación | Etapa 4 «Pendiente»; aprobaciones «sin flujo» | §1 |
| `NULL` no suma a P4, P/I ni «no aplica» | `_por_cve`, `_min_nivel`, `_valoracion`, `catEvEstado` | §3, `test_reporte_sin_prioridad.py` |
| Cada filtro da un conjunto identificable | Filtros en la URL; chips para los que vienen del panel | §2, §5 |
| Sin duplicados por joins | Una fila por hallazgo; cada hallazgo pertenece a un solo despliegue | `test_catalogo.py` |
| Bedrock solo desde artefacto aceptado por guard | `_documento_valido` (`estado == "aceptada"`) | `test_catalogo.py` |
| Sombra e hipotético rotulados y fuera de lo oficial | «sombra · no oficial»; L no disponible | §1, §5 |
| Sin endpoints ni privilegios sin contrato | Endpoints nuevos solo lectura, por la ruta existente; P0.8 aplicado | `test_*.py` |
| Demo explícito | `?demo` + aviso «Muestra de ejemplo» | §1 |
| El frontend no remedia ni escribe prioridades | Sin botones de estado; `ti_dashboard` sin escrituras de decisión | §5, §6 |
| Errores y retrasos visibles | `falla()`, `agente_error`, salud del flujo | `test_salud.py`, `test_catalogo.py` |

## 4. Pendiente (requiere decisión o datos que no existen)

| Tema | Qué falta | Quién |
|---|---|---|
| Resumen real de Slack con P0.4 | Confirmar el primer resumen diario después del 29-nov 00:03 UTC (widget S y logs del notificador) | Operación |
| Carga y cruce `-v2` | Reconciliar `lambdas/` con `produccion/lti-carga-vulnerabilidades-v2/` sin romper `migrar.sh` | Equipo de datos |
| Versión del motor | El contrato dice v1.3.3 y el núcleo `v1.3.0-aws-rds-unified` | Equipo del motor |
| `Iti-Martin` | Feed por HTTP sin TLS hacia el bucket raw; decidir HTTPS o retiro | Dueño de la función |
| Inventario | `activos_v3.csv` empaquetado en `-v2` difiere de `datos/activos.csv` | Equipo de datos |
| Decisión del dueño sobre el estado (HITL) | Implementado el 29-nov: `u_panel_decision`, `POST /api/decisiones`, la base valida dueño/justificación/vencimiento. Falta aplicar migración + despliegue y autorizar el usuario en `seguridad.rol_tenant` | Operación |
| Aprobación de la valoración P×I (Etapa B del motor) | No implementado: requiere tabla de valoraciones y que el motor active `DB_TRUST_OWNER_DECISIONS` | Equipo del motor |
| Calificación de asesorías | Implementado el 29-nov: `retroalimentacion_asesoria` (lista cerrada, sin texto libre) y widget de calidad | Operación |
| Simulador (L) y umbrales P×I (D) | Componente determinista autorizado y umbrales aprobados | Equipo del motor |
| Roles de responsabilidad (I) | Dueño del riesgo, implementador y revisor no existen como datos | Gobierno |
