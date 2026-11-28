// Prueba del catálogo analítico (visualizaciones A, B, C, Q) en modo demostración, con jsdom.
// Criterios del «Catálogo de 19 visualizaciones»: reproduce 3/2/4/1 -> 3/0/7/0, 1 sube / 2 bajan / 7 igual,
// 10 asesorías condicionadas y 0 aprobaciones; los filtros devuelven los hallazgos exactos; NULL no es P4;
// el texto de terceros no se ejecuta.  Uso: node frontend/pruebas/probar_catalogo.js frontend/index.html
const fs = require("fs"), { JSDOM, VirtualConsole } = require("jsdom");
const base = fs.readFileSync(process.argv[2], "utf8");
const espera = ms => new Promise(r => setTimeout(r, ms));
let ok = 0, fallas = 0;
const comprobar = (c, t) => { c ? ok++ : fallas++; console.log((c ? "  OK    " : "  FALLA ") + t); };

function cargar(html, hash) {
  const errores = [], vc = new VirtualConsole();
  vc.on("jsdomError", e => { if (!/Could not load|Not implemented: navigation/.test(String(e.message))) errores.push(String(e.message)); });
  vc.on("error", m => errores.push(String(m)));
  const dom = new JSDOM(html, { runScripts: "dangerously", pretendToBeVisual: true, url: "https://panel.ejemplo/?demo" + hash,
    virtualConsole: vc, beforeParse(w) {
      w.ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
      w.matchMedia = w.matchMedia || (() => ({ matches: false, addListener() {}, removeListener() {}, addEventListener() {} }));
      w.localStorage.clear();
    } });
  return { w: dom.window, d: dom.window.document, errores };
}
// Sustituye MOCK["catalogo"] por un objeto fijo (para nulos y texto hostil).
function conCatalogo(obj) {
  const i = base.indexOf('MOCK["catalogo"]='), j = base.indexOf('MOCK["asesoria"]=');
  return base.slice(0, i) + 'MOCK["catalogo"]=' + JSON.stringify(obj).replace(/<\//g, "<\\/") + ";\n" + base.slice(j);
}
const filas = d => d.querySelectorAll("#cat-cuerpo tbody tr").length;
const barras = (d, cls) => [...d.querySelectorAll(".ab-b." + cls)].map(b => +b.textContent);
const tarjeta = (d, etq) => { const k = [...d.querySelectorAll(".cat-k")].find(x => x.querySelector(".l").textContent === etq); return k && k.querySelector(".n").textContent; };

(async () => {
  console.log("== 1. Panel: A (centro de operaciones) y B (antes/después) con la muestra de 10 casos");
  let { w, d, errores } = cargar(base, "#panel"); await espera(1500);
  comprobar(!!d.querySelector('[data-id="a_ctx"]') && !!d.querySelector('[data-id="b_dist"]') && !!d.querySelector('[data-id="q_evid"]'), "se pintan los widgets A, B y Q");
  comprobar(/Muestra de ejemplo/.test(d.querySelector('[data-id="a_ctx"]').textContent), "A rotula la muestra como ejemplo (no universo ni datos reales)");
  comprobar(/sombra · no oficial/.test(d.querySelector('[data-id="a_ctx"]').textContent), "A rotula el motor como sombra, no oficial");
  comprobar(JSON.stringify(barras(d, "ab-of")) === "[3,2,4,1,0]", "B oficial: P1..P4 = 3/2/4/1, sin dato 0 → " + barras(d, "ab-of"));
  comprobar(JSON.stringify(barras(d, "ab-mo")) === "[3,0,7,0,0]", "B motor: P1..P4 = 3/0/7/0, sin dato 0 → " + barras(d, "ab-mo"));
  comprobar(tarjeta(d, "Hallazgos abiertos") === "10", "A: 10 hallazgos");
  comprobar(tarjeta(d, "P1 oficial (cruce)") === "3" && tarjeta(d, "P1 motor (sombra)") === "3", "A: 3 P1 oficial y 3 P1 motor");
  comprobar(tarjeta(d, "↑ Más urgentes en el motor") === "1" && tarjeta(d, "↓ Menos urgentes en el motor") === "2", "A: 1 sube, 2 bajan");
  comprobar(/7 sin cambio/.test(d.querySelector('[data-id="a_ctx"]').textContent), "A: 7 sin cambio");
  comprobar(tarjeta(d, "Asesorías aceptadas por el guard") === "10" && /10 condicionadas/.test(d.querySelector('[data-id="a_ctx"]').textContent), "A: 10 asesorías, 10 condicionadas");
  comprobar(tarjeta(d, "Aprobaciones del dueño") === "—" && /sin flujo de aprobación/.test(d.querySelector('[data-id="a_ctx"]').textContent), "A: aprobaciones sin flujo, no se inventa un número");
  const enlaceCrit = d.querySelector('[data-id="k_crit"] a.btn');
  comprobar(!!enlaceCrit && enlaceCrit.getAttribute("href") === "#hallazgos?of=1&na=0", "la tarjeta «Críticas abiertas» enlaza a su conjunto exacto");
  comprobar(errores.length === 0, "sin errores de JavaScript" + (errores.length ? ": " + errores.join(" | ") : ""));

  console.log("== 2. C: cola de investigación y filtros (cada KPI abre su conjunto exacto)");
  const casos = [["#hallazgos", 10], ["#hallazgos?cambio=baja", 2], ["#hallazgos?cambio=sube", 1], ["#hallazgos?of=4", 1],
    ["#hallazgos?mo=2", 0], ["#hallazgos?mo=3", 7], ["#hallazgos?of=1", 3], ["#hallazgos?ev=kev.sin_verificar", 10],
    ["#hallazgos?ap=sin_confirmar", 10], ["#hallazgos?rec=escalar", 2], ["#hallazgos?rev=1", 10], ["#hallazgos?kev=1&na=0", 2]];
  for (const [h, n] of casos) {
    ({ w, d, errores } = cargar(base, h)); await espera(700);
    comprobar(filas(d) === n && errores.length === 0, `${h} → ${n} hallazgos (${filas(d)})`);
  }
  ({ w, d, errores } = cargar(base, "#hallazgos")); await espera(700);
  comprobar(/10<\/b> hallazgos de 10 abiertos · 10 CVE únicas/.test(d.querySelector(".cat-cnt").innerHTML), "C muestra unidad y denominador (hallazgos, CVE, activos)");
  const s = d.querySelector('[data-f="cambio"]'); s.value = "baja"; s.dispatchEvent(new w.Event("change")); await espera(50);
  comprobar(filas(d) === 2 && /cambio=baja/.test(w.location.hash), "cambiar un filtro actualiza la tabla y la URL");
  d.querySelector("#cat-cuerpo tbody tr").click(); await espera(500);
  comprobar(!!d.getElementById("ase") && /1 · Cruce/.test(d.getElementById("ase").textContent), "un renglón abre la asesoría con las 4 etapas (J)");

  console.log("== 3. NULL no es P4; sin documento del motor = «sin evaluación»");
  const meta = { generado_en: "2026-11-28T18:00:00Z", unidad: "hallazgo", total: 2, tope: 300, truncado: false, con_motor: 1, sin_motor: 1,
    docs_en_ventana: 1, ventana_dias: 7, modo_motor: "sombra", agente_error: null, corridas: [], fuentes: {} };
  const ev = { kev: "sin_verificar", exposicion: "sin_advertencia", inventario: "sin_verificar", despliegue: "sin_verificar", nvd_cvss: "sin_verificar", impacto: "sin_verificar", aplicabilidad: "sin_confirmar" };
  const nulos = { meta, items: [
    { id: "n1", cve: "CVE-2026-0001", activo_codigo: "a", prioridad_oficial: null, motor: null, agente: null, evidencia: null, cambio: null, en_kev: false, estado: "pendiente_aprobacion_dueno" },
    { id: "n2", cve: "CVE-2026-0002", activo_codigo: "b", prioridad_oficial: 4, motor: { prioridad: 3 }, agente: { guard: "aceptada", recomendacion: "mantener", revision_requerida: true, condicion: "c" }, evidencia: ev, cambio: "sube", en_kev: false, estado: "confirmado" }] };
  ({ w, d, errores } = cargar(conCatalogo(nulos), "#panel")); await espera(1500);
  comprobar(JSON.stringify(barras(d, "ab-of")) === "[0,0,0,1,1]", "B oficial: el NULL va a «Sin dato», P4 sigue en 1 → " + barras(d, "ab-of"));
  comprobar(JSON.stringify(barras(d, "ab-mo")) === "[0,0,1,0,1]", "B motor: sin documento va a «Sin dato» → " + barras(d, "ab-mo"));
  const q = d.querySelector('[data-id="q_evid"]').textContent;
  comprobar(/Sin evaluación del motor/.test(q) && /Sin advertencia del motor/.test(q), "Q distingue «sin evaluación» de «sin advertencia»");
  comprobar(errores.length === 0, "sin errores de JavaScript" + (errores.length ? ": " + errores.join(" | ") : ""));
  ({ w, d, errores } = cargar(conCatalogo(nulos), "#hallazgos?of=4")); await espera(700);
  comprobar(filas(d) === 1, "filtro P4 oficial no incluye el NULL");
  ({ w, d, errores } = cargar(conCatalogo(nulos), "#hallazgos?of=sin")); await espera(700);
  comprobar(filas(d) === 1 && /Sin dato/.test(d.querySelector("#cat-cuerpo tbody").textContent) && /sin evaluación/.test(d.querySelector("#cat-cuerpo tbody").textContent), "el NULL se muestra como «Sin dato» y «sin evaluación»");

  console.log("== 4. Texto hostil (CVE, activo, dueño, aviso del servidor)");
  const x = '<img src=x onerror="window.__xss=1">';
  const hostil = { meta: Object.assign({}, meta, { total: 1, con_motor: 0, sin_motor: 1, agente_error: x, corridas: [{ corrida_id: x, ultimo: x }] }),
    items: [{ id: "h1", cve: x, activo_codigo: x, activo: x, dueno: x, ambiente: x, prioridad_oficial: 2, motor: null, agente: null, evidencia: null, cambio: null, en_kev: false, estado: x }] };
  for (const h of ["#panel", "#hallazgos"]) {
    ({ w, d, errores } = cargar(conCatalogo(hostil), h)); await espera(h === "#panel" ? 1500 : 700);
    comprobar(!d.querySelector("main img") && !w.__xss, `${h}: el texto hostil se muestra escapado, sin crear elementos`);
  }

  console.log("== 5. Etapa 2: D, G, K, S en el panel; F y L en la ficha; M, N, O, P en Tratamiento");
  ({ w, d, errores } = cargar(base, "#panel")); await espera(1500);
  const D = d.querySelector('[data-id="d_pxi"]');
  comprobar(!!D && D.querySelectorAll("td.tran-click").length === 0, "D: ninguna P/I condicionada se dibuja en la matriz");
  comprobar(/Condicionadas \(fuera\)/.test(D.textContent) && tarjeta(d, "Condicionadas (fuera)") === "10", "D: las 10 condicionadas van al contador aparte");
  const K = d.querySelector('[data-id="k_acc"]');
  comprobar(!!K && /sin estado acreditado/i.test(K.textContent) && !/aprobada/i.test(K.querySelector("tbody").textContent), "K: acciones sin estado acreditado, ninguna aprobada");
  const G = d.querySelector('[data-id="g_act"]');
  comprobar(!!G && G.querySelectorAll("tbody tr").length === 10, "G: una fila por activo (" + (G && G.querySelectorAll("tbody tr").length) + ")");
  const Sw = d.querySelector('[data-id="s_salud"]');
  comprobar(!!Sw && /Integración parcial/.test(Sw.textContent) && /sin asesoria valida/.test(Sw.textContent), "S: una ejecución SUCCEEDED se marca como integración parcial");
  comprobar(errores.length === 0, "sin errores de JavaScript" + (errores.length ? ": " + errores.join(" | ") : ""));
  ({ w, d, errores } = cargar(base, "#hallazgos")); await espera(700);
  d.querySelector("#cat-cuerpo tbody tr").click(); await espera(500);
  const ase = d.getElementById("ase").textContent;
  comprobar(/Reglas y factores del motor/.test(ase) && /VERIFICACION_PREVIA/.test(ase), "F: la ficha muestra las reglas del motor");
  comprobar(/Escenario hipotético/.test(ase) && /No disponible/.test(ase), "L: escenario hipotético como no disponible");
  ({ w, d, errores } = cargar(base, "#tratamiento")); await espera(900);
  const tr = d.querySelector("main").textContent;
  comprobar(/Flujo por estado/.test(tr) && /Responsables y carga pendiente/.test(tr) && /Antigüedad, plazos/.test(tr) && /Agrupación por componente/.test(tr), "Tratamiento: M, N, O y P presentes");
  comprobar(!d.querySelector("main button:not(#rtr)") || [...d.querySelectorAll("main button")].length === 0, "Tratamiento: sin botones para cambiar estados");
  comprobar(/Envoy · envoy · 1\.30\.2/.test(tr), "P: agrupa los hallazgos del mismo producto y versión");
  comprobar(errores.length === 0, "sin errores de JavaScript" + (errores.length ? ": " + errores.join(" | ") : ""));
  ({ w, d, errores } = cargar(base, "#hallazgos?comp=" + encodeURIComponent("Envoy · envoy · 1.30.2"))); await espera(700);
  comprobar(filas(d) === 2 && /Componente:/.test(d.querySelector("main").textContent), "el filtro por componente se aplica y se muestra como chip");

  console.log("== 6. H (dependencias), I (responsables) y R (cohortes)");
  ({ w, d, errores } = cargar(base, "#hallazgos")); await espera(700);
  d.querySelector("#cat-cuerpo tbody tr").click(); await espera(700);
  const dep = d.getElementById("ase-dep");
  comprobar(!!dep && /Dueño del activo/.test(dep.textContent) && /Ana García/.test(dep.textContent), "I: muestra dueño y equipo del activo");
  comprobar(dep && (dep.textContent.match(/Sin definir/g) || []).length === 3, "I: dueño del riesgo, implementador y revisor quedan «Sin definir»");
  comprobar(dep && /Dependen de este activo/.test(dep.textContent) && /auth-oidc/.test(dep.textContent) && /redis-sessions/.test(dep.textContent), "H: dependencias en ambas direcciones");
  comprobar(dep && dep.querySelectorAll(".dep-2").length === 1 && /no prueba que el hallazgo lo afecte/.test(dep.textContent), "H: distingue 2 saltos y aclara que no es impacto demostrado");
  comprobar(d.getElementById("ase").querySelectorAll("button").length === 1, "la ficha sigue sin acciones: el único botón es Cerrar");
  ({ w, d, errores } = cargar(base, "#panel")); await espera(1500);
  const R = d.querySelector('[data-id="r_hist"]');
  comprobar(!!R && /Historia insuficiente/.test(R.textContent) && R.querySelectorAll("tbody tr").length === 3, "R: cohortes con aviso de historia insuficiente");
  const hostilDep = base.replace(/MOCK\["dependencias"\]=\{hallazgo_id:"t1",activo:\{activo_codigo:"envoy-gateway"/, 'MOCK["dependencias"]={hallazgo_id:"t1",activo:{activo_codigo:"<img src=x onerror=window.__xss=1>"')
    .replace('activo_codigo:"auth-oidc"', 'activo_codigo:"<img src=x onerror=window.__xss=2>"');
  ({ w, d, errores } = cargar(hostilDep, "#hallazgos")); await espera(700);
  d.querySelector("#cat-cuerpo tbody tr").click(); await espera(700);
  comprobar(!d.querySelector("#ase img") && !w.__xss && /&lt;img|<img/.test(d.getElementById("ase-dep").textContent), "H: nombres hostiles se muestran escapados");

  console.log(`\n${ok} OK, ${fallas} FALLA`);
  process.exit(fallas ? 1 : 0);
})();
