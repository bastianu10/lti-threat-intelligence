// Prueba del catálogo analítico (visualizaciones A, B, C, Q) en modo demostración, con jsdom.
// Criterios del «Catálogo de 19 visualizaciones»: reproduce 3/2/4/1 -> 3/0/7/0, 1 sube / 2 bajan / 7 igual,
// 10 asesorías condicionadas y 0 aprobaciones; los filtros devuelven los hallazgos exactos; NULL no es P4;
// el texto de terceros no se ejecuta.  Uso: node frontend/pruebas/probar_catalogo.js frontend/index.html
const fs = require("fs"), { JSDOM, VirtualConsole } = require("jsdom");
// El panel carga app.js aparte (CSP sin scripts en linea); aqui se inserta en linea para poder sustituir datos.
const path = require("path"), html0 = fs.readFileSync(process.argv[2], "utf8");
const base = html0.replace('<script src="app.js"></script>', () => "<script>" + fs.readFileSync(path.join(path.dirname(process.argv[2]), "app.js"), "utf8") + "</script>");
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
  comprobar(!!enlaceCrit && enlaceCrit.getAttribute("href") === "#revisar?of=1&na=0", "la tarjeta «Críticas abiertas» enlaza a su conjunto exacto");
  comprobar(errores.length === 0, "sin errores de JavaScript" + (errores.length ? ": " + errores.join(" | ") : ""));

  console.log("== 2. C: cola de investigación y filtros (cada KPI abre su conjunto exacto)");
  const casos = [["#revisar?vista=todos", 10], ["#revisar", 4], ["#hallazgos?vista=cambio", 3], ["#revisar?vista=sin_asesoria", 0], ["#hallazgos?cambio=baja", 2], ["#hallazgos?cambio=sube", 1], ["#hallazgos?of=4", 1],
    ["#hallazgos?mo=2", 0], ["#hallazgos?mo=3", 7], ["#hallazgos?of=1", 3], ["#hallazgos?ev=kev.sin_verificar", 10],
    ["#hallazgos?ap=sin_confirmar", 10], ["#hallazgos?rec=escalar", 2], ["#hallazgos?rev=1", 10], ["#hallazgos?kev=1&na=0", 2]];
  for (const [h, n] of casos) {
    ({ w, d, errores } = cargar(base, h)); await espera(700);
    comprobar(filas(d) === n && errores.length === 0, `${h} → ${n} hallazgos (${filas(d)})`);
  }
  ({ w, d, errores } = cargar(base, "#revisar?vista=todos")); await espera(700);
  comprobar(/10<\/b> hallazgos en «Todos abiertos» · 10 abiertos en total · 10 CVE únicas/.test(d.querySelector(".cat-cnt").innerHTML), "C muestra unidad y denominador (hallazgos, CVE, activos)");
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
  comprobar([...d.getElementById("ase").querySelectorAll("button")].filter(b => !b.closest("#ase-hitl")).every(b => b.id === "ase-x" || b.getAttribute("role") === "tab" || b.hasAttribute("data-nav")), "fuera de decisión/calificación solo hay botones de cerrar, pestañas o navegación");
  ({ w, d, errores } = cargar(base, "#panel")); await espera(1500);
  const R = d.querySelector('[data-id="r_hist"]');
  comprobar(!!R && /Historia insuficiente/.test(R.textContent) && R.querySelectorAll("tbody tr").length === 3, "R: cohortes con aviso de historia insuficiente");
  const hostilDep = base.replace(/MOCK\["dependencias"\]=\{hallazgo_id:"t1",activo:\{activo_codigo:"envoy-gateway"/, 'MOCK["dependencias"]={hallazgo_id:"t1",activo:{activo_codigo:"<img src=x onerror=window.__xss=1>"')
    .replace('activo_codigo:"auth-oidc"', 'activo_codigo:"<img src=x onerror=window.__xss=2>"');
  ({ w, d, errores } = cargar(hostilDep, "#hallazgos")); await espera(700);
  d.querySelector("#cat-cuerpo tbody tr").click(); await espera(700);
  comprobar(!d.querySelector("#ase img") && !w.__xss && /&lt;img|<img/.test(d.getElementById("ase-dep").textContent), "H: nombres hostiles se muestran escapados");

  console.log("== 7. HITL: decisión del dueño y calificación de la asesoría");
  const abrirFicha = async (html, hash = "#hallazgos") => {
    const r = cargar(html, hash); await espera(700);
    r.d.querySelector("#cat-cuerpo tbody tr").click(); await espera(900); return r;
  };
  ({ w, d, errores } = await abrirFicha(base));
  const f = d.getElementById("dec-f");
  comprobar(!!f && f.querySelectorAll('input[name="dec"]').length === 3, "el dueño ve solo las 3 decisiones que la base le permite");
  const rev = d.getElementById("dec-rev");
  comprobar(rev.disabled, "sin elegir, no se puede revisar");
  f.querySelector('input[value="riesgo_aceptado"]').click(); f.dispatchEvent(new w.Event("change")); await espera(30);
  comprobar(!d.getElementById("dec-jw").hidden && !d.getElementById("dec-vw").hidden && rev.disabled, "aceptar el riesgo pide justificación y vencimiento");
  d.getElementById("dec-j").value = "corta"; d.getElementById("dec-j").dispatchEvent(new w.Event("input"));
  d.getElementById("dec-v").value = d.getElementById("dec-v").min; d.getElementById("dec-v").dispatchEvent(new w.Event("input")); await espera(30);
  comprobar(rev.disabled && /faltan 15/.test(d.getElementById("dec-jc").textContent), "justificación de menos de 20 caracteres no basta");
  d.getElementById("dec-j").value = "Compensado por WAF; parche en la ventana del 15-dic."; d.getElementById("dec-j").dispatchEvent(new w.Event("input")); await espera(30);
  comprobar(!rev.disabled, "con justificación y vencimiento se puede revisar");
  f.dispatchEvent(new w.Event("submit", { cancelable: true })); await espera(30);
  comprobar(/no se puede deshacer/.test(d.getElementById("dec-conf").textContent) && !!d.getElementById("dec-ok"), "pide confirmación explícita antes de registrar");
  d.getElementById("dec-ok").click(); await espera(900);
  const hitl = d.getElementById("ase-hitl").textContent;
  comprobar(/Riesgo aceptado/.test(hitl) && /Compensado por WAF/.test(hitl) && !d.getElementById("dec-f"), "tras confirmar: queda en el historial y ya no hay decisiones pendientes");
  const g = d.getElementById("ret-f");
  comprobar(!!g && !g.querySelector("textarea, input[type=text], input:not([type])"), "la calificación no tiene campos de texto libre");
  g.querySelector('input[value="parcial"]').click(); g.dispatchEvent(new w.Event("change"));
  g.querySelector('input[value="plan_accionable"]').click(); g.dispatchEvent(new w.Event("submit", { cancelable: true })); await espera(900);
  comprobar(/Ya la calificaste: Parcialmente útil · Plan accionable/.test(d.getElementById("ase-hitl").textContent), "la calificación queda registrada y no se repite");
  comprobar(errores.length === 0, "sin errores de JavaScript" + (errores.length ? ": " + errores.join(" | ") : ""));
  const noDueno = base.replace('usuario:{id:"u1",nombre:"Ana García"},es_dueno:true,', 'usuario:{id:"u2",nombre:"Carlos"},es_dueno:false,')
    .replace(/transiciones:\[\{hacia:"confirmado"[^\]]*\]/, "transiciones:[]");
  ({ w, d, errores } = await abrirFicha(noDueno));
  comprobar(!d.getElementById("dec-f") && /Solo el dueño del activo \(Ana García\)/.test(d.getElementById("ase-hitl").textContent), "quien no es dueño no ve controles de decisión");
  const hostilHist = base.replace('historial:[],mis_calificaciones', 'historial:[{estado_anterior:"pendiente_aprobacion_dueno",estado_nuevo:"confirmado",decidido_en:"2026-11-28T10:00:00Z",justificacion:"<img src=x onerror=window.__xss=3>",vence_en:null,decidido_por:"<b>x</b>"}],mis_calificaciones');
  ({ w, d, errores } = await abrirFicha(hostilHist));
  comprobar(!d.querySelector("#ase-hitl img, #ase-hitl b b") && !w.__xss, "el historial escapa justificación y nombres");

  console.log("== 8. Navegación para revisar: listas, pestañas de la ficha, J/K y rutas anteriores");
  ({ w, d, errores } = cargar(base, "#revisar")); await espera(800);
  const vistas = [...d.querySelectorAll(".vista")].map(v => v.textContent.replace(/\s+/g, " ").trim());
  comprobar(JSON.stringify(vistas) === JSON.stringify(["Mis hallazgos 4", "Todos abiertos 10", "Cambió de clasificación 3", "Piden revisión humana 10", "Sin asesoría 0", "Decisiones recientes 4"]), "listas con su conteo: " + vistas.join(" | "));
  comprobar(d.querySelector(".vista.on").textContent.startsWith("Mis hallazgos") && !d.querySelector("details.cat-mas").open, "por defecto: mis hallazgos y filtros plegados");
  d.querySelector("#cat-cuerpo tbody tr").click(); await espera(900);
  const tabs = [...d.querySelectorAll("#ase [role=tab]")].map(t => t.textContent);
  comprobar(JSON.stringify(tabs) === '["Decidir","Asesoría","Contexto"]' && !d.getElementById("ase-pan-decidir").hidden && d.getElementById("ase-pan-asesoria").hidden, "la ficha abre en «Decidir» con 3 pestañas");
  comprobar(/Recomendación de urgencia/.test(d.getElementById("ase-pan-decidir").textContent) && !!d.querySelector("#ase-pan-decidir #dec-f") && /Por qué tiene esta prioridad/.test(d.getElementById("ase-pan-asesoria").textContent) && /Reglas y factores del motor/.test(d.getElementById("ase-pan-contexto").textContent), "cada pestaña tiene lo suyo (decisión primero)");
  comprobar(/1 de 4/.test(d.querySelector(".ase-nav").textContent) && d.querySelector('[data-nav="-1"]').disabled, "navegación: 1 de 4, sin anterior");
  d.querySelector('[data-tab="contexto"]').click();
  d.dispatchEvent(new w.KeyboardEvent("keydown", { key: "j", bubbles: true })); await espera(900);
  comprobar(/2 de 4/.test(d.querySelector(".ase-nav").textContent) && d.getElementById("ase-t").textContent === "CVE-2026-27733", "J pasa al siguiente hallazgo de la lista");
  comprobar(!d.getElementById("ase-pan-contexto").hidden, "al avanzar se conserva la pestaña elegida");
  d.dispatchEvent(new w.KeyboardEvent("keydown", { key: "k", bubbles: true })); await espera(900);
  comprobar(/1 de 4/.test(d.querySelector(".ase-nav").textContent), "K vuelve al anterior");
  ({ w, d, errores } = cargar(base, "#bandeja")); await espera(800);
  comprobar(d.querySelector(".vista.on").textContent.startsWith("Decisiones recientes") && d.querySelectorAll("#cat-cuerpo tbody tr").length === 4, "#bandeja (ruta anterior) abre «Decisiones recientes»");
  ({ w, d, errores } = cargar(base, "#configuracion")); await espera(800);
  comprobar(d.querySelector("#nav-ajustes").getAttribute("aria-current") === "page" && d.querySelector("#subnav [aria-current=page]").textContent === "Fuentes y alertas" && /Usuarios/.test(d.getElementById("subnav").textContent), "#configuracion abre Ajustes › Fuentes y alertas (la demo es administradora: ve «Usuarios»)");
  ({ w, d, errores } = cargar(base, "#transiciones")); await espera(800);
  comprobar(d.querySelector("#subnav [aria-current=page]").textContent === "Transiciones de prioridad" && /Matriz de transición/.test(d.getElementById("main").textContent), "#transiciones abre Seguimiento › Transiciones");
  comprobar([...d.querySelectorAll(".nav a")].map(a => a.textContent).join(",") === "Panel,Revisar,Seguimiento,Reporte,Ajustes", "el menú tiene 5 entradas");
  comprobar(errores.length === 0, "sin errores de JavaScript" + (errores.length ? ": " + errores.join(" | ") : ""));

  console.log(`\n${ok} OK, ${fallas} FALLA`);
  process.exit(fallas ? 1 : 0);
})();
