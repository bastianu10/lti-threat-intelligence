(function(){
"use strict";
/* CSP sin 'unsafe-inline' en style-src: el HTML que arma el panel no lleva atributos style; los estilos de cada
   elemento viajan en data-estilo y se aplican por CSSOM (element.style), que la CSP permite porque no ejecuta codigo.
   Todo texto de terceros pasa por esc(), asi que un dato no puede inyectar su propio data-estilo. */
function aplicarEstilo(el){el.style.cssText=el.getAttribute("data-estilo");el.removeAttribute("data-estilo")}
function aplicarEstilos(n){if(n.nodeType!==1)return;if(n.hasAttribute("data-estilo"))aplicarEstilo(n);
  var xs=n.querySelectorAll("[data-estilo]");for(var i=0;i<xs.length;i++)aplicarEstilo(xs[i])}
new MutationObserver(function(ms){for(var i=0;i<ms.length;i++)for(var j=0;j<ms[i].addedNodes.length;j++)aplicarEstilos(ms[i].addedNodes[j])})
  .observe(document.documentElement,{childList:true,subtree:true});
/* ---------- utilidades ---------- */
var $=function(s,r){return (r||document).querySelector(s)};
var KEY="lti-dash-v1",AUTH_KEY="lti-auth-v1";
function lsGet(k){try{return JSON.parse(localStorage.getItem(k))}catch(e){return null}}
function lsSet(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){}}
function lsDel(k){try{localStorage.removeItem(k)}catch(e){}}
/* La sesion vive solo en esta pestana (sessionStorage) y nunca guarda el refresh token. */
function ssGet(k){try{return JSON.parse(sessionStorage.getItem(k))}catch(e){return null}}
function ssSet(k,v){try{sessionStorage.setItem(k,JSON.stringify(v))}catch(e){}}
function ssDel(k){try{sessionStorage.removeItem(k)}catch(e){}}
function clone(o){return JSON.parse(JSON.stringify(o))}
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}
var MES=["ene","feb","mar","abr","may","jun","jul","ago","sep","oct","nov","dic"];
function corta(dia){var p=String(dia).slice(0,10).split("-");return (+p[2])+" "+MES[+p[1]-1]}
function hace(iso){var s=(Date.now()-new Date(iso).getTime())/1000;if(isNaN(s))return "—";if(s<90)return "hace un momento";if(s<3600)return "hace "+Math.round(s/60)+" min";if(s<86400)return "hace "+Math.round(s/3600)+" h";return "hace "+Math.round(s/86400)+" d"}
function cuando(iso){var d=new Date(iso);if(isNaN(d))return "—";return d.getDate()+" "+MES[d.getMonth()]+", "+String(d.getHours()).padStart(2,"0")+":"+String(d.getMinutes()).padStart(2,"0")}
function duracion(a,b){var s=Math.round((new Date(b)-new Date(a))/1000);if(isNaN(s)||s<0)return "";return s>=60?Math.floor(s/60)+" min "+String(s%60).padStart(2,"0")+" s":s+" s"}
var IC={
  grip:'<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><circle cx="9" cy="6" r="1.6"/><circle cx="15" cy="6" r="1.6"/><circle cx="9" cy="12" r="1.6"/><circle cx="15" cy="12" r="1.6"/><circle cx="9" cy="18" r="1.6"/><circle cx="15" cy="18" r="1.6"/></svg>',
  left:'<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m15 6-6 6 6 6"/></svg>',
  right:'<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m9 6 6 6-6 6"/></svg>',
  minus:'<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M6 12h12"/></svg>',
  plus:'<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M12 6v12M6 12h12"/></svg>',
  eyeoff:'<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3l18 18M10.6 6.1A9.7 9.7 0 0 1 12 6c5 0 8.5 4 9.5 6-.4.8-1.2 2-2.4 3.1M6.5 7.6C4.6 8.9 3.3 10.7 2.5 12c1 2 4.5 6 9.5 6 1.4 0 2.7-.3 3.8-.8"/></svg>',
  up:'<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 19V5M5 12l7-7 7 7"/></svg>',
  down:'<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 5v14M5 12l7 7 7-7"/></svg>',
  check:'<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="m5 12 5 5 9-10"/></svg>',
  warn:'<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4 2.5 20h19L12 4ZM12 10v5M12 18v.01"/></svg>',
  x:'<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"><path d="M6 6l12 12M18 6 6 18"/></svg>',
  pause:'<svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor"><rect x="6" y="5" width="4" height="14" rx="1"/><rect x="14" y="5" width="4" height="14" rx="1"/></svg>',
  clock:'<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
  sun:'<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5 19 19M5 19l1.5-1.5M17.5 6.5 19 5"/></svg>',
  refresh:'<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 11a8 8 0 0 0-14.5-4M4 4v4h4M4 13a8 8 0 0 0 14.5 4M20 20v-4h-4"/></svg>',
  edit:'<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 20h4L19 9l-4-4L4 16v4ZM13.5 6.5l4 4"/></svg>',
  box:'<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4 7v10l8 4 8-4V7l-8-4ZM4 7l8 4 8-4M12 11v10"/></svg>',
  cloud:'<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M7 18a4 4 0 0 1-.6-7.96A5.5 5.5 0 0 1 17 9a4.5 4.5 0 0 1 .5 9H7Z"/></svg>',
  db:'<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></svg>',
  user:'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c1.5-3.5 4.5-5 8-5s6.5 1.5 8 5"/></svg>',
  lock:'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>',
  key:'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M16 7l3 3"/></svg>',
  eye:'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="3"/></svg>',
  shield:'<svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4 6v6c0 4.5 3.2 7.8 8 9 4.8-1.2 8-4.5 8-9V6l-8-3Z"/><path d="m9 12 2 2 4-4"/></svg>',
  fn:'<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="m8 6-5 6 5 6M16 6l5 6-5 6M14 4l-4 16"/></svg>'
};

/* ---------- modo: conectado a la API o demostracion ---------- */
var CFG=window.LTI_CONFIG||null;
/* P0.6: el modo demo requiere ?demo explícito en la URL.
   Si CFG es null y no hay ?demo, se muestra un error de configuración. */
var DEMO=/[?&]demo\b/.test(location.search);

/* datos de ejemplo con la misma forma que devuelve la API (solo para el modo demostracion) */
function rng(seed){var s=seed;return function(){s=(s*1664525+1013904223)%4294967296;return s/4294967296}}
var MOCK=(function(){
  var r=rng(7),N=90,pts=[],c=11,a=24,m=41,b=60,HOY=Date.UTC(2026,10,18);
  for(var i=0;i<N;i++){c=Math.max(3,Math.round(c+(r()-.46)*2.6));a=Math.max(8,Math.round(a+(r()-.47)*4));m=Math.max(15,Math.round(m+(r()-.5)*5));b=Math.max(30,Math.round(b+(r()-.5)*3));
    pts.push({dia:new Date(HOY-(N-1-i)*864e5).toISOString().slice(0,10),criticas:c,altas:a,medias:m,bajas:b})}
  function sp(n,base,amp){var q=rng(n),o=[],v=base;for(var i=0;i<14;i++){v=Math.max(1,Math.round(v+(q()-.5)*amp));o.push(v)}return o}
  var s1=sp(1,10,3),s2=sp(2,5,2),s3=sp(3,8,3),s4=sp(4,13,2),s5=sp(5,8,2),s6=sp(6,6,3);
  var serie=s1.map(function(_,i){return {dia:new Date(HOY-(13-i)*864e5).toISOString().slice(0,10),criticas:s1[i],kev:s2[i],epss_alto:s3[i],activos_expuestos:s4[i],sin_registrar:s5[i],sla_por_vencer:s6[i]}});
  var ahora=Date.now();
  return {
    "resumen":{hoy:{criticas:26,altas:39,medias:29,bajas:63,kev:5,epss_alto:17,sla_por_vencer:6,activos_expuestos:13,activos_total:80,sin_registrar:8},
      cambio:{criticas:2,kev:1,epss_alto:0,activos_expuestos:-1,sin_registrar:2,sla_por_vencer:0},comparado_con:"2026-11-11",serie_corta:serie},
    "tendencia":{puntos:pts},
    "hallazgos":{items:[
      {cve:"CVE-2026-31842",activo_codigo:"envoy-gateway",cvss:9.8,epss:0.91,en_kev:true,prioridad_final:1,estado:"pendiente_aprobacion_dueno",expuesto_internet:true},
      {cve:"CVE-2026-29107",activo_codigo:"kubernetes-prod",cvss:8.8,epss:0.74,en_kev:true,prioridad_final:1,estado:"en_remediacion",expuesto_internet:false},
      {cve:"CVE-2026-30415",activo_codigo:"nginx-edge",cvss:9.1,epss:0.58,en_kev:false,prioridad_final:1,estado:"pendiente_aprobacion_dueno",expuesto_internet:true},
      {cve:"CVE-2026-27733",activo_codigo:"postgres-pricing",cvss:8.1,epss:0.33,en_kev:false,prioridad_final:2,estado:"en_remediacion",expuesto_internet:false},
      {cve:"CVE-2026-28560",activo_codigo:"redis-sessions",cvss:7.5,epss:0.46,en_kev:false,prioridad_final:2,estado:"pendiente_aprobacion_dueno",expuesto_internet:false},
      {cve:"CVE-2026-26019",activo_codigo:"envoy-mesh",cvss:7.4,epss:0.12,en_kev:false,prioridad_final:2,estado:"confirmado",expuesto_internet:false},
      {cve:"CVE-2026-25871",activo_codigo:"grafana-ops",cvss:6.1,epss:0.07,en_kev:false,prioridad_final:3,estado:"pendiente_aprobacion_dueno",expuesto_internet:false},
      {cve:"CVE-2026-24390",activo_codigo:"kafka-events",cvss:5.9,epss:0.03,en_kev:false,prioridad_final:3,estado:"pendiente_aprobacion_dueno",expuesto_internet:false}]},
    "recursos":{items:[{tipo:"dynamodb",nombre:"lti-activos",primera_vez:new Date(ahora-3*864e5).toISOString()},{tipo:"dynamodb",nombre:"lti-hallazgos",primera_vez:new Date(ahora-3*864e5).toISOString()},
      {tipo:"ec2",nombre:"lti-cmdb",primera_vez:new Date(ahora-2*864e5).toISOString()},{tipo:"lambda",nombre:"lti-carga-vulnerabilidades",primera_vez:new Date(ahora-2*864e5).toISOString()},
      {tipo:"s3",nombre:"ejemplo-bucket-a",primera_vez:new Date(ahora-864e5).toISOString()},{tipo:"s3",nombre:"ejemplo-bucket-b",primera_vez:new Date(ahora-864e5).toISOString()}]},
    "cobertura":{items:[{tipo:"lambda",total:12,registrados:9,sin_registrar:3},{tipo:"s3",total:14,registrados:9,sin_registrar:5},{tipo:"rds",total:3,registrados:3,sin_registrar:0},{tipo:"ec2",total:6,registrados:5,sin_registrar:1},{tipo:"dynamodb",total:4,registrados:2,sin_registrar:2},{tipo:"eks",total:2,registrados:2,sin_registrar:0}]},
    "por-criticidad":{items:[{criticidad:5,total:18},{criticidad:4,total:41},{criticidad:3,total:57},{criticidad:2,total:24}]},
    "ambiguos":{items:[{cve:"CVE-2026-31211",activo:"kubernetes-prod",motivo:"Sin rango de versión en NVD"},{cve:"CVE-2026-30902",activo:"envoy-mesh",motivo:"Versión del componente no declarada"},{cve:"CVE-2026-29988",activo:"postgres-pricing",motivo:"Rango en formato no estándar"}]},
    "sistema/ejecuciones":{items:[0,1,2,3,4].map(function(i){var ini=ahora-4*3600e3-i*864e5,mal=i===3;return {nombre:"demo"+i,estado:mal?"FAILED":"SUCCEEDED",inicio:new Date(ini).toISOString(),fin:new Date(ini+(mal?65:240+i*7)*1000).toISOString(),motivo:mal?"El conector NVD respondió 503":""}})},
    "sistema/configuracion":{feeds:{nvd:{freq:"24h",hora:12,dow:"MON",pausado:false},epss:{freq:"24h",hora:12,dow:"MON",pausado:false},osv:{freq:"24h",hora:12,dow:"MON",pausado:false}},
      cmdb:{intervalo:6},alertas:{slack:true,canal:"#lti-alertas",minPrio:"baja",epss:0.5,soloKev:false,resumen:true,hora:9}}
  };
})();
MOCK["reporte-semanal"]=(function(){var hoy=new Date(),f=function(d){var x=new Date(hoy.getTime()-d*864e5);return x.toISOString().slice(0,10)};
  return {periodo:{desde:f(6),hasta:f(0),semana:"Ejemplo",generado_en:hoy.toISOString()},
    postura:{abiertos:9,cves:4,sistemas:5,por_prioridad:{"1":3,"2":2,"3":4,"4":0},cambio_abiertos:3,cambio_criticas:1},
    serie:Array.apply(null,Array(14)).map(function(_,i){return {dia:f(13-i),criticas:i>6?3:1,altas:i>9?2:1,medias:3+(i>10?1:0),bajas:0}}),
    plazos:{en_plazo:6,vencidos:3,max_dias_vencido:13,pct_en_plazo:67,vencen_7d:1},kev:{cves:1,activos:3,produccion:3},
    movimiento:{nuevos:4,cerrados:1,reabiertos:0},decisiones_pendientes:8,
    procesos:[{proceso:"Autenticación de usuarios (ejemplo)",prioridad:1,cves:1,kev:true,vencido:true,escalar:0,consecuencia:"Robo de sesiones de pasajeros y conductores."},
              {proceso:"Bloqueo de bicicletas (ejemplo)",prioridad:2,cves:1,kev:false,vencido:false,escalar:1,consecuencia:"Bicicletas que no se liberan o no se bloquean."}],
    top:[{cve:"CVE-0000-0001",prioridad:1,kev:true,internet:true,fecha_limite:f(13),dias:-13,activos:["auth-oidc","alb-envoy","notifications"],n_activos:3,ia:"mantener"},
         {cve:"CVE-0000-0002",prioridad:2,kev:false,internet:false,fecha_limite:f(-6),dias:6,activos:["lock-orchestrator"],n_activos:1,ia:"escalar"}],
    agente:{disponible:true,casos_semana:63,costo_estimado_usd:3.97,recomendaciones:{escalar:2,mantener:7,revisar_a_la_baja:0}}}})();
MOCK["sistema/usuarios"]={items:[
  {username:"ana.garcia",correo:"ana.garcia@lyft.example",grupos:["admin"],habilitado:true,estado:"CONFIRMED",mfa:true,creado:"2026-09-01T10:00:00Z"},
  {username:"carlos.ruiz",correo:"carlos.ruiz@lyft.example",grupos:["lectura"],habilitado:true,estado:"CONFIRMED",mfa:true,creado:"2026-09-15T14:30:00Z"},
  {username:"diana.lopez",correo:"diana.lopez@lyft.example",grupos:["lectura"],habilitado:true,estado:"FORCE_CHANGE_PASSWORD",mfa:false,creado:"2026-10-02T09:00:00Z"},
  {username:"esteban.mora",correo:"esteban.mora@lyft.example",grupos:["lectura"],habilitado:false,estado:"CONFIRMED",mfa:false,creado:"2026-10-20T11:00:00Z"}
]};
MOCK["inventario-opciones"]={
  usuarios:[{id:"11111111-1111-1111-1111-111111111111",nombre:"Ana García",correo:"ana.garcia@lyft.example"},
    {id:"22222222-2222-2222-2222-222222222222",nombre:"Carlos Ruiz",correo:"carlos.ruiz@lyft.example"}],
  equipos:[{id:"33333333-3333-3333-3333-333333333333",nombre:"Plataforma"},{id:"44444444-4444-4444-4444-444444444444",nombre:"Datos"}],
  dominios:["Movilidad","Pagos","Identidad","Operación"],
  tipos:["servicio","base_datos","servidor","contenedor","funcion_serverless","aplicacion_movil","red","saas","otro"],
  capas:["presentacion","aplicacion","datos","infraestructura","red"],
  clasificaciones:["publica","interna","confidencial","restringida"]};
(function(){var f=function(d){return new Date(Date.now()-d*864e5).toISOString()};
MOCK["bandeja"]={estados_orden:["pendiente_aprobacion_dueno","confirmado","en_remediacion","remediado","falso_positivo","riesgo_aceptado"],
  por_estado:{pendiente_aprobacion_dueno:4,confirmado:1,en_remediacion:2,remediado:3,falso_positivo:1,riesgo_aceptado:1},
  items:[
    {id:"11111111-1111-1111-1111-111111111101",cve:"CVE-2026-31842",activo_codigo:"envoy-gateway",activo:"Envoy API Gateway",criticidad:"critico",ambiente:"produccion",estado:"pendiente_aprobacion_dueno",prioridad_final:1,en_kev:true,fecha_limite:f(-2),detectado_en:f(3),decidido_en:null,estado_anterior:null,decidido_por:null,justificacion:null},
    {id:"11111111-1111-1111-1111-111111111102",cve:"CVE-2026-29107",activo_codigo:"kubernetes-prod",activo:"Clúster Kubernetes",criticidad:"critico",ambiente:"produccion",estado:"en_remediacion",prioridad_final:1,en_kev:true,fecha_limite:f(-5),detectado_en:f(9),decidido_en:f(2),estado_anterior:"confirmado",decidido_por:"Ana García",justificacion:"Parche en despliegue progresivo."},
    {id:"11111111-1111-1111-1111-111111111103",cve:"CVE-2026-27733",activo_codigo:"postgres-pricing",activo:"PostgreSQL de precios",criticidad:"alto",ambiente:"produccion",estado:"confirmado",prioridad_final:2,en_kev:false,fecha_limite:f(-9),detectado_en:f(6),decidido_en:f(1),estado_anterior:"pendiente_aprobacion_dueno",decidido_por:"Ana García",justificacion:"Aplica; se agenda ventana."},
    {id:"11111111-1111-1111-1111-111111111104",cve:"CVE-2026-28560",activo_codigo:"redis-sessions",activo:"Redis de sesiones",criticidad:"alto",ambiente:"produccion",estado:"pendiente_aprobacion_dueno",prioridad_final:2,en_kev:false,fecha_limite:f(-14),detectado_en:f(1),decidido_en:null,estado_anterior:null,decidido_por:null,justificacion:null},
    {id:"11111111-1111-1111-1111-111111111105",cve:"CVE-2026-25871",activo_codigo:"grafana-ops",activo:"Grafana de operación",criticidad:"medio",ambiente:"interno",estado:"pendiente_aprobacion_dueno",prioridad_final:3,en_kev:false,fecha_limite:f(-20),detectado_en:f(2),decidido_en:null,estado_anterior:null,decidido_por:null,justificacion:null}],
  decisiones:[
    {hallazgo_id:"11111111-1111-1111-1111-111111111102",estado_anterior:"confirmado",estado_nuevo:"en_remediacion",decidido_en:f(2),justificacion:"Parche en despliegue progresivo.",vence_en:null,decidido_por:"Ana García"},
    {hallazgo_id:"11111111-1111-1111-1111-111111111103",estado_anterior:"pendiente_aprobacion_dueno",estado_nuevo:"confirmado",decidido_en:f(1),justificacion:"Aplica; se agenda ventana.",vence_en:null,decidido_por:"Ana García"},
    {hallazgo_id:"11111111-1111-1111-1111-111111111199",estado_anterior:"pendiente_aprobacion_dueno",estado_nuevo:"riesgo_aceptado",decidido_en:f(4),justificacion:"Expuesto solo en red interna; mitigación compensatoria.",vence_en:f(-120),decidido_por:"Carlos Ruiz"},
    {hallazgo_id:"11111111-1111-1111-1111-111111111198",estado_anterior:"en_remediacion",estado_nuevo:"remediado",decidido_en:f(6),justificacion:"Verificado tras el parche.",vence_en:null,decidido_por:"Ana García"}]};
})();
MOCK["transiciones"]={total:10,comparables:10,no_comparable:0,escalaciones:1,reducciones:2,sin_cambio:7,
  nota:"Cambio de clasificación oficial→motor sombra; no implica remediación. El motor opera en modo sombra.",
  matriz:[{oficial:1,motor:1,n:3},{oficial:1,motor:2,n:0},{oficial:1,motor:3,n:0},{oficial:1,motor:4,n:0},
    {oficial:2,motor:1,n:0},{oficial:2,motor:2,n:0},{oficial:2,motor:3,n:2},{oficial:2,motor:4,n:0},
    {oficial:3,motor:1,n:0},{oficial:3,motor:2,n:0},{oficial:3,motor:3,n:4},{oficial:3,motor:4,n:0},
    {oficial:4,motor:1,n:0},{oficial:4,motor:2,n:0},{oficial:4,motor:3,n:1},{oficial:4,motor:4,n:0}],
  items:[
    {id:"t1",cve:"CVE-2026-31842",activo_codigo:"envoy-gateway",activo:"Envoy API Gateway",estado:"pendiente_aprobacion_dueno",en_kev:true,oficial:1,motor:1},
    {id:"t2",cve:"CVE-2026-30415",activo_codigo:"nginx-edge",activo:"NGINX edge",estado:"confirmado",en_kev:false,oficial:1,motor:1},
    {id:"t3",cve:"CVE-2026-29107",activo_codigo:"kubernetes-prod",activo:"Clúster Kubernetes",estado:"en_remediacion",en_kev:true,oficial:1,motor:1},
    {id:"t4",cve:"CVE-2026-27733",activo_codigo:"postgres-pricing",activo:"PostgreSQL de precios",estado:"confirmado",en_kev:false,oficial:2,motor:3},
    {id:"t5",cve:"CVE-2026-28560",activo_codigo:"redis-sessions",activo:"Redis de sesiones",estado:"pendiente_aprobacion_dueno",en_kev:false,oficial:2,motor:3},
    {id:"t6",cve:"CVE-2026-25871",activo_codigo:"grafana-ops",activo:"Grafana de operación",estado:"pendiente_aprobacion_dueno",en_kev:false,oficial:3,motor:3},
    {id:"t7",cve:"CVE-2026-24390",activo_codigo:"kafka-events",activo:"Kafka de eventos",estado:"pendiente_aprobacion_dueno",en_kev:false,oficial:3,motor:3},
    {id:"t8",cve:"CVE-2026-23118",activo_codigo:"vault-secrets",activo:"Vault de secretos",estado:"confirmado",en_kev:false,oficial:3,motor:3},
    {id:"t9",cve:"CVE-2026-22044",activo_codigo:"elasticsearch-logs",activo:"Elasticsearch de logs",estado:"pendiente_aprobacion_dueno",en_kev:false,oficial:3,motor:3},
    {id:"t10",cve:"CVE-2026-21007",activo_codigo:"minio-backups",activo:"MinIO de respaldos",estado:"pendiente_aprobacion_dueno",en_kev:false,oficial:4,motor:3}]};
MOCK["catalogo"]=(function(){
  /* Mismos 10 casos FICTICIOS de la matriz de ejemplo (distribución documentada 3/2/4/1 -> 3/0/7/0); no son datos reales. */
  var hoy=Date.now(),dias=[2,5,9,1,12,20,3,7,15,30],EV={kev:"sin_verificar",exposicion:"sin_verificar",inventario:"sin_verificar",despliegue:"sin_verificar",nvd_cvss:"sin_verificar",impacto:"sin_verificar",aplicabilidad:"sin_confirmar"};
  var items=MOCK["transiciones"].items.map(function(t,i){
    var cambio=t.motor<t.oficial?"sube":t.motor>t.oficial?"baja":"igual";
    return {id:t.id,cve:t.cve,activo_codigo:t.activo_codigo,activo:t.activo,criticidad:[5,5,5,4,4,3,4,5,3,3][i],ambiente:"produccion",
      expuesto_internet:i<2,estado:t.estado,prioridad_oficial:t.oficial,puntaje_riesgo:90-i*7,en_kev:t.en_kev,epss:[0.71,0.42,0.63,0.08,0.12,0.03,0.05,0.02,0.01,0.04][i],
      cvss:[9.8,8.6,9.1,7.5,7.2,6.5,6.1,5.9,5.3,4.8][i],fecha_limite:null,detectado_en:new Date(hoy-dias[i]*864e5).toISOString(),no_aplica:false,
      dominio_negocio:["Movilidad","Movilidad","Operación","Pagos","Identidad","Operación","Operación","Identidad","Operación","Operación"][i],dueno:i%3?"Carlos Ruiz":"Ana García",dueno_id:i%3?"u2":"u1",
      motor:{prioridad:t.motor,base:t.motor,piso:null,tipo:"investigacion",aplicabilidad:"candidate",version:"motor de ejemplo"},
      agente:{guard:"aceptada",guard_version:"output-guard-v2.1",recomendacion:(i===0||i===2)?"escalar":"mantener",revision_requerida:true,motivos:["aplicabilidad_dudosa","kev_no_verificado"],
        condicion:"condicionada_a_confirmar_aplicabilidad",estado_propuesta:"pendiente_aprobacion_dueno",n_verificar:4,corrida_id:"demo0000",generado_en:new Date(hoy-36e5).toISOString(),reutilizada:false},
      vendor:["Envoy","F5","CNCF","PostgreSQL","Redis","Grafana","Apache","HashiCorp","Elastic","MinIO"][i],
      producto:["envoy","nginx","kubernetes","postgresql","redis","grafana","kafka","vault","elasticsearch","minio"][i],
      version:["1.30.2","1.25.3","1.29.4","15.4","7.2.1","10.2.0","3.6.1","1.15.2","8.11.0","2024-01"][i],
      evidencia:clone(EV),cambio:cambio}});
  items.forEach(function(it){it.agente.valoracion={estado:"condicionada",p:null,i:null,condicion:"condicionada_a_confirmar_aplicabilidad"};
    it.agente.acciones={plan:{verificacion:2,contencion:1},controles:{preventivo:1,detectivo:1}}});
  /* dos hallazgos más del mismo componente que el primero, para que la agrupación por componente (P) tenga un ejemplo */
  items[1].vendor="Envoy";items[1].producto="envoy";items[1].version="1.30.2";
  return {meta:{generado_en:new Date().toISOString(),unidad:"hallazgo",total:10,tope:300,truncado:false,con_motor:10,sin_motor:0,docs_en_ventana:10,ventana_dias:7,
    modo_motor:"sombra",agente_error:null,muestra:"10 casos ficticios con la distribución documentada (no son datos reales)",
    corridas:[{corrida_id:"demo0000",ultimo:new Date(hoy-36e5).toISOString()}],
    fuentes:{oficial:"RDS · v_lista_oficial (cruce determinista)",motor:"S3 · motor contextual en sombra (no oficial)",agente:"S3 · asesoría aceptada por output guard (no vinculante)"}},items:items};
})();
MOCK["asesoria"]={disponible:true,vigente:true,corrida_id:"demo0000",generado_en:new Date(Date.now()-36e5).toISOString(),modelo:"modelo de ejemplo",confianza:0.5,
  motor:{prioridad_final:1,prioridad_base:1,piso:1,tipo:"investigacion",aplicabilidad:"candidate",version:"(ejemplo)"},
  explicacion:"Ejemplo: el motor asigna la prioridad más alta de investigación porque la vulnerabilidad figura en KEV y el activo está expuesto. Primero hay que confirmar que la versión instalada está afectada.",
  recomendacion:{efectiva:"mantener",propuesta:"mantener",justificacion:"Ejemplo: la prioridad ya es la máxima; la urgencia se expresa en el plan."},
  escenario:{amenaza:"Ejemplo: atacante remoto no autenticado",vector:"Red pública",proceso:"Ejemplo: autenticación de usuarios",consecuencia:"Ejemplo: suplantación e interrupción del servicio",tecnicas:["T1190"]},
  plan:[{orden:1,tipo:"verificacion",descripcion:"Ejemplo: confirmar la versión desplegada."},{orden:2,tipo:"contencion",descripcion:"Ejemplo: restringir el acceso mientras se confirma."}],
  controles:[{tipo:"preventivo",descripcion:"Ejemplo: actualizar a la versión corregida."}],mitigacion_temporal:"Ejemplo: limitar el acceso de red.",
  datos_a_verificar:[{ruta_campo:"componente.version",motivo:"Ejemplo: confirmar la versión exacta."}],observaciones:[],
  propuesta_dueno:{probabilidad:3,impacto:3,condicion:"condicionada_a_confirmar_aplicabilidad",estado:"pendiente_aprobacion_dueno"},
  revision:{requerida:true,prioridad:"alta",motivos:["aplicabilidad_dudosa","requiere_validacion_dueno"]},
  motor_reglas:{razones:[{codigo:"APLICABILIDAD",explicacion:"Ejemplo: estado de aplicabilidad candidate."},{codigo:"VERIFICACION_PREVIA",explicacion:"Ejemplo: no se calcula riesgo confirmado sin demostrar aplicabilidad."},{codigo:"PISO_CRUCE_CONSIDERADO",explicacion:"Ejemplo: piso del cruce P1; final P1."}],
    advertencias:["KEV_NO_VERIFICADO","EXPOSICION_SIN_EVIDENCIA","INVENTARIO_NO_VIGENTE"],origen_piso:"kev",piso_efectivo:1,escala:"ordinal_1_9"},
  contexto_negocio:{version:"ejemplo",aprobado:false}};
MOCK["dependencias"]={hallazgo_id:"t1",activo:{activo_codigo:"envoy-gateway",activo:"Envoy API Gateway",criticidad:5,ambiente:"produccion",dominio_negocio:"Movilidad"},
  responsables:{dueno_activo:"Ana García",equipo:"Plataforma",dueno_riesgo:null,implementador:null,revisor_seguridad:null},
  nodos:[{despliegue_id:"d1",activo_codigo:"auth-oidc",criticidad:5,salto:1,direccion:"dependiente",hallazgos_abiertos:1,peor_prioridad:2},
    {despliegue_id:"d2",activo_codigo:"app-movil",criticidad:4,salto:2,direccion:"dependiente",hallazgos_abiertos:0,peor_prioridad:null},
    {despliegue_id:"d3",activo_codigo:"redis-sessions",criticidad:4,salto:1,direccion:"depende_de",hallazgos_abiertos:1,peor_prioridad:2}],
  aristas:[],truncado:false,fuente:"Ejemplo · despliegue_dependencias, 2 saltos"};
MOCK["yo"]={usuario:{id:"u1",nombre:"Ana García"}};
MOCK["decision-opciones"]={hallazgo_id:"t1",estado:"pendiente_aprobacion_dueno",cerrado:false,dueno:{id:"u1",nombre:"Ana García"},usuario:{id:"u1",nombre:"Ana García"},es_dueno:true,
  transiciones:[{hacia:"confirmado",requiere_justificacion:false,requiere_vencimiento:false},{hacia:"falso_positivo",requiere_justificacion:true,requiere_vencimiento:true},{hacia:"riesgo_aceptado",requiere_justificacion:true,requiere_vencimiento:true}],
  transiciones_existen:true,historial:[],mis_calificaciones:[],retroalimentacion_disponible:true,
  motivos:["explicacion_clara","plan_accionable","escenario_correcto","escenario_incorrecto","aplicabilidad_incorrecta","plan_no_aplicable","datos_desactualizados","prioridad_mal_explicada","informacion_insuficiente"]};
MOCK["retroalimentacion-resumen"]={total:6,asesorias_calificadas:5,por_calificacion:{util:3,parcial:2,incorrecta:1},
  por_motivo:{explicacion_clara:3,plan_accionable:2,escenario_correcto:1,escenario_incorrecto:1,aplicabilidad_incorrecta:1,plan_no_aplicable:0,datos_desactualizados:2,prioridad_mal_explicada:0,informacion_insuficiente:1}};
MOCK["historial"]=(function(){var f=function(d){return new Date(Date.now()-d*864e5).toISOString().slice(0,10)};return {dias_con_metricas:10,suficiente:false,
  cohortes:[{dia:f(0),detectados:3,abiertos:3,cerrados:0,con_cambio_prioridad:0,con_decision:0},{dia:f(2),detectados:4,abiertos:4,cerrados:0,con_cambio_prioridad:0,con_decision:0},{dia:f(5),detectados:3,abiertos:3,cerrados:0,con_cambio_prioridad:0,con_decision:0}],
  nota:"Una cohorte = hallazgos detectados el mismo día; cada hallazgo cuenta una vez."}})();
MOCK["sistema/salud"]=(function(){var ahora=Date.now();return {nota:"SUCCEEDED solo indica que la máquina terminó; 'integración' revisa motor, agente y avisos.",
  items:[0,1,2,3,4,5].map(function(i){var ini=ahora-(i*3+1)*36e5,res=i===2,par=i===4;
    return {nombre:"ejemplo-"+i,estado:"SUCCEEDED",inicio:new Date(ini).toISOString(),fin:new Date(ini+9*6e4).toISOString(),tipo:res?"resumen":"fuentes",
      integracion:par?"parcial":"completa",motivos:par?["1 caso(s) sin asesoria valida"]:[],
      motor:res?null:{evaluados:10,errores:0,estado:"ok"},agente:res?null:{casos:10,omitidos:0,disponible:true,por_estado:par?{asesorado:9,sin_asesoria:1}:{reutilizado:10}},
      avisos:{mensajes:res?1:0,enviadas:res?1:null,fallidas:res?0:null}}})}})();

/* ---------- sesion (Cognito) ---------- */
lsDel(AUTH_KEY);
var AUTH=DEMO?{id:"demo",grupos:["admin"],correo:"demo@lyft.example",exp:9e12}:ssGet(AUTH_KEY);
function jwt(t){try{return JSON.parse(decodeURIComponent(escape(atob(t.split(".")[1].replace(/-/g,"+").replace(/_/g,"/")))))}catch(e){return {}}}
function cognito(accion,cuerpo){
  return fetch("https://cognito-idp."+CFG.region+".amazonaws.com/",{method:"POST",
    headers:{"Content-Type":"application/x-amz-json-1.1","X-Amz-Target":"AWSCognitoIdentityProviderService."+accion},body:JSON.stringify(cuerpo)})
  .then(function(r){return r.json().then(function(j){if(!r.ok){var e=new Error(j.message||j.__type||"Error");e.tipo=j.__type||"";throw e}return j})});
}
function guardarSesion(res,refresh){
  var p=jwt(res.IdToken);
  AUTH={id:res.IdToken,refresh:res.RefreshToken||refresh,exp:(p.exp||0)*1000,grupos:p["cognito:groups"]||[],correo:p.email||p["cognito:username"]||""};
  ssSet(AUTH_KEY,{id:AUTH.id,exp:AUTH.exp,grupos:AUTH.grupos,correo:AUTH.correo});
}
function cerrarSesion(){AUTH=null;ssDel(AUTH_KEY);lsDel(AUTH_KEY);cache={};location.hash="";route()}
function refrescar(){
  if(!AUTH||!AUTH.refresh)return Promise.reject(new Error("sin sesion"));
  return cognito("InitiateAuth",{AuthFlow:"REFRESH_TOKEN_AUTH",ClientId:CFG.clientId,AuthParameters:{REFRESH_TOKEN:AUTH.refresh}})
    .then(function(j){guardarSesion(j.AuthenticationResult,AUTH.refresh)});
}
function api(path,o){
  o=o||{};
  if(DEMO){return new Promise(function(ok,mal){setTimeout(function(){
    var base=path.split("?")[0];
    if(o.method==="PUT"&&base==="configuracion"){ok({configuracion:o.body,aplicado:{nvd:"aplicado",epss:"aplicado",osv:"aplicado",cmdb:"aplicado"}});return}
    if(o.method==="POST"&&base==="activos"){ok({ok:true,id:"demo-"+Date.now(),codigo:(o.body||{}).codigo});return}
    if(o.method==="POST"&&base==="decisiones"){var b=o.body||{};MOCK["decision-opciones"].historial.unshift({estado_anterior:MOCK["decision-opciones"].estado,estado_nuevo:b.estado_nuevo,decidido_en:new Date().toISOString(),justificacion:b.justificacion,vence_en:b.vence_en,decidido_por:"Ana García (ejemplo)"});MOCK["decision-opciones"].estado=b.estado_nuevo;MOCK["decision-opciones"].transiciones=[];ok({ok:true});return}
    if(o.method==="POST"&&base==="retroalimentacion"){var r=o.body||{};MOCK["decision-opciones"].mis_calificaciones.push({corrida_id:r.corrida_id,calificacion:r.calificacion,motivos:r.motivos||[]});ok({ok:true});return}
    if(o.method==="POST"){ok({iniciada:new Date().toISOString(),fuente:(o.body||{}).fuente});return}
    var d=MOCK[base];if(!d){mal(new Error("sin datos"));return}
    if(base==="tendencia"){var m=/dias=(\d+)/.exec(path);var n=m?+m[1]:30;ok({dias:n,puntos:d.puntos.slice(-n)});return}
    ok(d)},250)})}
  function llamar(){return fetch("/api/"+path,{method:o.method||"GET",headers:{"Authorization":"Bearer "+AUTH.id,"Content-Type":"application/json"},body:o.body?JSON.stringify(o.body):undefined})}
  var previa=(AUTH&&AUTH.exp&&AUTH.exp-Date.now()<60000)?refrescar().catch(function(){}):Promise.resolve();
  return previa.then(llamar).then(function(r){
    if(r.status!==401)return r;
    return refrescar().then(llamar,function(){cerrarSesion();throw new Error("Tu sesión terminó. Inicia sesión otra vez.")})
  }).then(function(r){
    return r.json().catch(function(){return {}}).then(function(j){
      if(r.status===401||r.status===403&&!j.error){cerrarSesion();throw new Error("Tu sesión terminó. Inicia sesión otra vez.")}
      if(!r.ok){var e=new Error(j.error||"Error "+r.status);e.status=r.status;throw e}
      return j})});
}
/* ---------- asesoría del agente (solo lectura, no vinculante) ----------
   Todo texto que viene del agente se escapa con esc() antes de pintarse: el contenido lo genera un modelo
   a partir de fuentes de terceros y se trata como no confiable. El panel no ofrece ninguna acción sobre él. */
var ASE_REC={escalar:"Propone adelantar la atención (escalar)",mantener:"Mantener la prioridad del motor",revisar_a_la_baja:"Propone revisar a la baja"};
var ASE_MOT={aplicabilidad_dudosa:"Aplicabilidad no confirmada",exposicion_no_verificada:"Exposición sin verificar",inventario_no_vigente:"Inventario sin recertificar",kev_no_verificado:"KEV sin verificar",dependencias_no_verificadas:"Dependencias sin verificar",requiere_validacion_dueno:"Requiere validación del dueño",restriccion_motor_revision_humana:"El motor exige revisión humana",agente_reporta_discrepancia:"El agente reporta discrepancias en los datos",agente_recomienda_escalar:"El agente recomienda escalar",confianza_baja:"Confianza baja",dominio_sin_modelo_negocio:"Dominio sin modelo de negocio",texto_contradice_prioridad_motor:"El texto contradice la prioridad del motor",texto_asigna_nivel_riesgo:"El texto asigna un nivel de riesgo propio"};
var ASE_TIPO={verificacion:"Verificación",contencion:"Contención",remediacion:"Remediación",preventivo:"Preventivo",detectivo:"Detectivo",correctivo:"Correctivo",compensatorio:"Compensatorio"};
function aseTecla(e){if(e.key==="Escape"){aseCerrar();return}
  var t=e.target&&e.target.tagName;if(t==="INPUT"||t==="TEXTAREA"||t==="SELECT"||e.ctrlKey||e.metaKey||e.altKey)return;
  if(e.key==="j"||e.key==="J"){e.preventDefault();aseIr(1)}else if(e.key==="k"||e.key==="K"){e.preventDefault();aseIr(-1)}}
function aseCerrar(){var f=document.getElementById("ase-fondo");if(f)f.remove();document.removeEventListener("keydown",aseTecla);
  if(aseCerrar.foco&&document.contains(aseCerrar.foco))aseCerrar.foco.focus();aseCerrar.foco=null}
function aseSec(t,h){return h?'<section class="ase-sec"><h3>'+t+'</h3>'+h+'</section>':''}
function aseLista(xs,fn,tag){return xs&&xs.length?'<'+(tag||"ul")+' class="ase-l">'+xs.map(fn).join("")+'</'+(tag||"ul")+'>':''}
var ASE_TAB="decidir",ASE_NAV=null;
var ASE_TABS=[["decidir","Decidir"],["asesoria","Asesoría"],["contexto","Contexto"]];
function aseTab(t){ASE_TAB=t;var f=document.getElementById("ase");if(!f)return;
  f.querySelectorAll("[data-tab]").forEach(function(b){var on=b.dataset.tab===t;b.setAttribute("aria-selected",on);b.tabIndex=on?0:-1});
  f.querySelectorAll(".ase-pan").forEach(function(p){p.hidden=p.dataset.pan!==t})}
function aseIr(paso){var n=ASE_NAV;if(!n)return;var k=n.i+paso;if(k<0||k>=n.lista.length)return;
  abrirAsesoria(n.lista[k],n.filas&&n.filas[k],{lista:n.lista,i:k,filas:n.filas})}
function abrirAsesoria(fila,boton,nav){
  aseCerrar();aseCerrar.foco=boton||null;ASE_NAV=nav||null;
  var f=document.createElement("div");f.id="ase-fondo";
  var navHtml=nav&&nav.lista.length>1?'<div class="ase-nav"><button class="btn sm" data-nav="-1"'+(nav.i===0?' disabled':'')+' aria-label="Hallazgo anterior (K)">◂ Anterior</button><span>'+(nav.i+1)+' de '+nav.lista.length+'</span><button class="btn sm" data-nav="1"'+(nav.i===nav.lista.length-1?' disabled':'')+' aria-label="Hallazgo siguiente (J)">Siguiente ▸</button></div>':'';
  f.innerHTML='<aside id="ase" role="dialog" aria-modal="true" aria-labelledby="ase-t"><header><div><h2 id="ase-t">'+esc(fila.cve||"Hallazgo")+'</h2><p class="mono">'+esc(fila.activo_codigo||"")+'</p></div><button class="iconbtn" id="ase-x" aria-label="Cerrar">'+IC.x+'</button></header>'+navHtml+
    '<div class="ase-aviso">'+IC.warn+'<span><b>Asesoría de IA, no vinculante.</b> No cambia la prioridad ni el estado del hallazgo. El dueño del activo decide.</span></div>'+
    '<div class="ase-tabs" role="tablist" aria-label="Secciones de la ficha">'+ASE_TABS.map(function(t){return '<button role="tab" data-tab="'+t[0]+'" aria-controls="ase-pan-'+t[0]+'">'+t[1]+'</button>'}).join("")+'</div>'+
    '<div id="ase-c"><div class="ase-pan" id="ase-pan-decidir" data-pan="decidir" role="tabpanel"><div id="ase-pd"><p class="empty">Cargando…</p></div><div id="ase-hitl"></div></div>'+
    '<div class="ase-pan" id="ase-pan-asesoria" data-pan="asesoria" role="tabpanel" hidden><div id="ase-pa"><p class="empty">Cargando…</p></div></div>'+
    '<div class="ase-pan" id="ase-pan-contexto" data-pan="contexto" role="tabpanel" hidden><div id="ase-pc"></div><div id="ase-dep"></div></div></div></aside>';
  document.body.appendChild(f);
  f.addEventListener("click",function(e){if(e.target===f)aseCerrar()});
  document.getElementById("ase-x").addEventListener("click",aseCerrar);document.addEventListener("keydown",aseTecla);
  f.querySelectorAll("[data-tab]").forEach(function(b){b.addEventListener("click",function(){aseTab(b.dataset.tab)});
    b.addEventListener("keydown",function(e){var k=ASE_TABS.map(function(t){return t[0]}),x=k.indexOf(b.dataset.tab);
      if(e.key==="ArrowRight"||e.key==="ArrowLeft"){e.preventDefault();var y=k[(x+(e.key==="ArrowRight"?1:k.length-1))%k.length];aseTab(y);f.querySelector('[data-tab="'+y+'"]').focus()}})});
  f.querySelectorAll("[data-nav]").forEach(function(b){b.addEventListener("click",function(){aseIr(+b.dataset.nav)})});
  aseTab(ASE_TAB);
  document.getElementById("ase-x").focus();
  api("asesoria?hallazgo="+encodeURIComponent(fila.id||"")).then(function(a){
    var pd=document.getElementById("ase-pd"),pa=document.getElementById("ase-pa"),pc=document.getElementById("ase-pc");if(!pd)return;
    if(a&&a.disponible){var x=aseHtml(a,fila);pd.innerHTML=x.decidir;pa.innerHTML=x.asesoria;pc.innerHTML=x.contexto}
    else{var mot='<p class="empty">'+esc(a&&a.motivo||"Sin asesoría disponible.")+'</p>';pd.innerHTML=mot;pa.innerHTML=mot;pc.innerHTML=""}
    hitlCargar(fila,a&&a.disponible?a:null);
  },function(e){var pd=document.getElementById("ase-pd"),pa=document.getElementById("ase-pa");var m='<p class="empty">'+esc(e.message)+'</p>';if(pd)pd.innerHTML=m;if(pa)pa.innerHTML=m;hitlCargar(fila,null)});
  api("dependencias?hallazgo="+encodeURIComponent(fila.id||"")).then(function(d){
    var c=document.getElementById("ase-dep");if(c)c.innerHTML=depHtml(d);
  },function(e){var c=document.getElementById("ase-dep");if(c)c.innerHTML=aseSec("Activo, responsables y dependencias",'<p class="empty">'+esc(e.message)+'</p>')});
}
/* HITL: decisión del DUEÑO sobre el estado del hallazgo y calificación de la asesoría. La base es la autoridad
   (aplicar_decision(): solo el dueño, justificación, vencimiento); el panel solo ofrece lo que la API dice que esta
   persona puede aplicar y pide confirmación explícita. La calificación usa motivos de lista cerrada: no hay texto
   libre que pueda llegar al modelo. */
var DEC_ACCION={confirmado:"Confirmar que aplica",falso_positivo:"Marcar como falso positivo",riesgo_aceptado:"Aceptar el riesgo",
  en_remediacion:"Pasar a remediación",remediado:"Marcar como remediado",pendiente_aprobacion_dueno:"Volver a pendiente"};
var RETRO_CAL={util:"Útil",parcial:"Parcialmente útil",incorrecta:"Incorrecta"};
var RETRO_MOT={explicacion_clara:"Explicación clara",plan_accionable:"Plan accionable",escenario_correcto:"Escenario correcto",
  escenario_incorrecto:"Escenario incorrecto",aplicabilidad_incorrecta:"Aplicabilidad mal evaluada",plan_no_aplicable:"Plan no aplicable",
  datos_desactualizados:"Datos desactualizados",prioridad_mal_explicada:"Prioridad mal explicada",informacion_insuficiente:"Información insuficiente"};
function fechaISO(d){return new Date(Date.now()+d*864e5).toISOString().slice(0,10)}
function hitlCargar(fila,a){
  var c=document.getElementById("ase-hitl");if(!c)return;
  c.innerHTML='<p class="empty" data-estilo="padding:8px 0">Cargando decisión…</p>';
  api("decision-opciones?hallazgo="+encodeURIComponent(fila.id||"")).then(function(o){
    var x=document.getElementById("ase-hitl");if(x){x.innerHTML=decHtml(o)+retroHtml(o,a);hitlEnlazar(x,o,a,fila)}
  },function(e){var x=document.getElementById("ase-hitl");if(x)x.innerHTML=aseSec("Decisión del dueño",'<p class="empty">'+esc(e.message)+'</p>')});
}
function decHtml(o){
  var hist=(o.historial||[]).length?'<ol class="dec-hist">'+o.historial.map(function(h){return '<li><b>'+esc(ESTADO[h.estado_nuevo]||h.estado_nuevo)+'</b> <span class="cat-sub">'+esc(cuando(h.decidido_en))+' · '+esc(h.decidido_por||"—")+(h.vence_en?' · vence '+esc(repFecha(h.vence_en)):'')+'</span>'+(h.justificacion?'<span class="cat-sub">'+esc(h.justificacion)+'</span>':'')+'</li>'}).join("")+'</ol>':'<p class="ase-m">Sin decisiones registradas.</p>';
  var cuerpo='<p>Estado actual: '+estPill(o.estado)+'</p>';
  if(!o.usuario)cuerpo+='<p class="ase-m">Tu cuenta no está registrada como usuario del inventario, así que no puedes decidir.</p>';
  else if(!o.es_dueno)cuerpo+='<p class="ase-m">Solo el dueño del activo'+(o.dueno&&o.dueno.nombre?' (<b>'+esc(o.dueno.nombre)+'</b>)':'')+' puede decidir sobre este hallazgo.</p>';
  else if(!(o.transiciones||[]).length)cuerpo+='<p class="ase-m">En este estado no hay decisiones que te correspondan.</p>';
  else cuerpo+='<form id="dec-f" class="dec-f" novalidate><fieldset><legend>Tu decisión</legend>'+o.transiciones.map(function(t){
      return '<label class="dec-op"><input type="radio" name="dec" value="'+esc(t.hacia)+'" data-j="'+(t.requiere_justificacion?1:0)+'" data-v="'+(t.requiere_vencimiento?1:0)+'"> '+esc(DEC_ACCION[t.hacia]||t.hacia)+'</label>'}).join("")+'</fieldset>'+
    '<label class="dec-campo" id="dec-jw" hidden>Justificación <span class="cat-sub" id="dec-jc">mínimo 20 caracteres</span><textarea id="dec-j" rows="3" maxlength="2000"></textarea></label>'+
    '<label class="dec-campo" id="dec-vw" hidden>Vence el <span class="cat-sub">entre mañana y 365 días; después el hallazgo vuelve a revisión</span><input type="date" id="dec-v" min="'+fechaISO(1)+'" max="'+fechaISO(365)+'"></label>'+
    '<p class="dec-err" id="dec-err" role="alert" hidden></p><div id="dec-conf" hidden></div>'+
    '<button type="submit" class="btn sm" id="dec-rev" disabled>Revisar decisión</button></form>';
  return aseSec("Decisión del dueño",cuerpo+'<p class="ase-m">Queda registrada a tu nombre en una bitácora que no se puede modificar. No cambia la prioridad del motor.</p><h4 class="dec-h">Historial</h4>'+hist);
}
function retroHtml(o,a){
  if(!a||!a.corrida_id)return "";
  if(o.retroalimentacion_disponible===false)return aseSec("¿Te sirvió esta asesoría?",'<p class="ase-m">La calificación aún no está habilitada en la base.</p>');
  if(!o.usuario)return "";
  var ya=(o.mis_calificaciones||[]).filter(function(m){return String(m.corrida_id)===String(a.corrida_id)})[0];
  if(ya)return aseSec("¿Te sirvió esta asesoría?",'<p>Ya la calificaste: <b>'+esc(RETRO_CAL[ya.calificacion]||ya.calificacion)+'</b>'+((ya.motivos||[]).length?' · '+ya.motivos.map(function(m){return esc(RETRO_MOT[m]||m)}).join(", "):'')+'.</p>');
  return aseSec("¿Te sirvió esta asesoría?",'<form id="ret-f" class="dec-f" novalidate><fieldset><legend>Calificación</legend><div class="ret-cal">'+
    Object.keys(RETRO_CAL).map(function(k){return '<label class="dec-op"><input type="radio" name="cal" value="'+k+'"> '+RETRO_CAL[k]+'</label>'}).join("")+'</div></fieldset>'+
    '<fieldset><legend>Motivos (opcional)</legend><div class="ret-mot">'+(o.motivos||[]).map(function(m){return '<label class="dec-op"><input type="checkbox" name="mot" value="'+esc(m)+'"> '+esc(RETRO_MOT[m]||m)+'</label>'}).join("")+'</div></fieldset>'+
    '<p class="dec-err" id="ret-err" role="alert" hidden></p><button type="submit" class="btn sm" id="ret-env" disabled>Enviar calificación</button></form>'+
    '<p class="ase-m">Sirve para medir la calidad del agente y armar sus casos de prueba. Solo motivos de una lista: nada de lo que escribas llega al modelo.</p>');
}
function hitlEnlazar(x,o,a,fila){
  var f=x.querySelector("#dec-f");
  if(f){
    var jw=f.querySelector("#dec-jw"),vw=f.querySelector("#dec-vw"),j=f.querySelector("#dec-j"),v=f.querySelector("#dec-v"),
        jc=f.querySelector("#dec-jc"),rev=f.querySelector("#dec-rev"),err=f.querySelector("#dec-err"),conf=f.querySelector("#dec-conf");
    function sel(){return f.querySelector('input[name="dec"]:checked')}
    function valido(){var r=sel();if(!r)return false;var nj=j.value.trim().length;
      jc.textContent=r.dataset.j==="1"?(nj<20?"faltan "+(20-nj)+" caracteres":"listo"):"opcional";
      return !(r.dataset.j==="1"&&nj<20)&&!(r.dataset.v==="1"&&!(v.value&&v.value>=v.min&&v.value<=v.max))}
    function act(){var r=sel();jw.hidden=!r;vw.hidden=!r||r.dataset.v!=="1";conf.hidden=true;conf.innerHTML="";rev.hidden=false;rev.disabled=!valido();err.hidden=true}
    f.addEventListener("change",act);j.addEventListener("input",act);v.addEventListener("input",act);
    f.addEventListener("submit",function(e){e.preventDefault();if(!valido())return;var r=sel();
      conf.innerHTML='<div class="dec-conf"><p>Vas a cambiar el estado de <b>'+esc(fila.cve||"")+'</b> en <b>'+esc(fila.activo_codigo||"")+'</b> de <b>'+esc(ESTADO[o.estado]||o.estado)+'</b> a <b>'+esc(ESTADO[r.value]||r.value)+'</b>'+(r.dataset.v==="1"?' hasta el <b>'+esc(repFecha(v.value))+'</b>':'')+'. Queda a tu nombre y no se puede deshacer.</p>'+
        '<div class="dec-btns"><button type="button" class="btn sm pri" id="dec-ok">Confirmar decisión</button><button type="button" class="btn sm" id="dec-no">Volver</button></div></div>';
      conf.hidden=false;rev.hidden=true;
      conf.querySelector("#dec-no").addEventListener("click",act);
      conf.querySelector("#dec-ok").addEventListener("click",function(){var b=this;b.disabled=true;b.textContent="Registrando…";
        api("decisiones",{method:"POST",body:{hallazgo_id:fila.id,estado_nuevo:r.value,justificacion:j.value.trim()||null,vence_en:r.dataset.v==="1"?v.value:null}}).then(function(){
          cache={};toast("Decisión registrada.");hitlCargar(fila,a)},
          function(e2){err.textContent=e2.message;err.hidden=false;act()})});
      conf.querySelector("#dec-ok").focus()});
  }
  var g=x.querySelector("#ret-f");
  if(g){var env=g.querySelector("#ret-env"),er=g.querySelector("#ret-err");
    g.addEventListener("change",function(){env.disabled=!g.querySelector('input[name="cal"]:checked')});
    g.addEventListener("submit",function(e){e.preventDefault();var c=g.querySelector('input[name="cal"]:checked');if(!c)return;
      env.disabled=true;env.textContent="Enviando…";
      var mot=[].slice.call(g.querySelectorAll('input[name="mot"]:checked')).map(function(m){return m.value});
      api("retroalimentacion",{method:"POST",body:{hallazgo_id:fila.id,corrida_id:a.corrida_id,calificacion:c.value,motivos:mot}}).then(function(){
        toast("Gracias: calificación registrada.");hitlCargar(fila,a)},
        function(e2){er.textContent=e2.message;er.hidden=false;env.disabled=false;env.textContent="Enviar calificación"})})}
}

/* I (responsables) + H (dependencias a 2 saltos). Relaciones verificadas del inventario; una dependencia técnica no es
   compromiso confirmado ni impacto demostrado, así que no se colorea ni se "propaga" nada. */
function depHtml(d){
  var a=d.activo||{},r=d.responsables||{},ns=d.nodos||[];
  function rol(t,v){return '<li><span class="dep-rol">'+t+'</span>'+(v?'<b>'+esc(v)+'</b>':'<span class="pill st-off">Sin definir</span>')+'</li>'}
  var resp='<ol class="dep-cad">'+rol("Activo",(a.activo||a.activo_codigo||"")+(a.criticidad?" · criticidad "+a.criticidad:""))+rol("Dueño del activo",r.dueno_activo)+rol("Equipo",r.equipo)+
    rol("Dueño del riesgo",r.dueno_riesgo)+rol("Implementa la corrección",r.implementador)+rol("Revisión de seguridad",r.revisor_seguridad)+'</ol>'+
    '<p class="ase-m">Dueño y equipo vienen del inventario. Los demás roles no existen todavía como datos: se muestran sin definir, no se suponen. Ser dueño no equivale a aprobar.</p>';
  function col(dir,titulo){var xs=ns.filter(function(n){return n.direccion===dir});
    return '<div class="dep-col"><h4>'+titulo+' <span class="cat-sub">'+xs.length+'</span></h4>'+(xs.length?xs.map(function(n){
      return '<div class="dep-n'+(n.salto>1?' dep-2':'')+'"><b>'+esc(n.activo_codigo||"—")+'</b><span class="cat-sub">'+(n.salto>1?'2 saltos':'directa')+(n.criticidad?' · criticidad '+n.criticidad:'')+' · '+(n.hallazgos_abiertos?n.hallazgos_abiertos+' hallazgo'+(n.hallazgos_abiertos===1?'':'s')+' abierto'+(n.hallazgos_abiertos===1?'':'s')+(n.peor_prioridad?' (P'+n.peor_prioridad+')':''):'sin hallazgos abiertos')+'</span></div>'}).join(""):'<p class="cat-sub">Ninguna registrada.</p>')+'</div>'}
  var grafo=ns.length?'<div class="dep-g">'+col("dependiente","Dependen de este activo")+'<div class="dep-centro"><span>←</span><b>'+esc(a.activo_codigo||"")+'</b><span>→</span></div>'+col("depende_de","Este activo depende de")+'</div>':
    '<p class="empty">El inventario no registra dependencias para este despliegue.</p>';
  return aseSec("Responsables",resp)+aseSec("Dependencias del despliegue",grafo+
    '<p class="ase-m">'+esc(d.fuente||"")+(d.truncado?' · se muestran los primeros nodos':'')+'. Que un activo dependa de otro no prueba que el hallazgo lo afecte: hay que verificarlo.</p>');
}
function aseHtml(a,fila){
  var P={};
  var m=a.motor||{},pc=PRIO[fila.prioridad_final],pm=PRIO[m.prioridad_final],r=a.recomendacion||{},es=a.escenario||{},
      pd=a.propuesta_dueno||{},rv=a.revision||{},cx=a.contexto_negocio||{};
  /* Evolucion de la prioridad en cuatro etapas (acordado con el equipo del motor, 24-nov). Reglas: lo oficial, lo sombra,
     lo hipotetico y lo decidido se distinguen; no hay prioridad simulada si la aplicabilidad esta condicionada; el agente
     nunca fija una prioridad; el ejemplo sintetico nunca se presenta como aprobacion real. */
  function etMeta(meta){var r=(meta||[]).filter(function(x){return x[1]!=null&&x[1]!==""}).map(function(x){
      return '<span class="et-mk">'+esc(x[0])+'</span><span class="et-mv">'+esc(x[1])+'</span>'}).join("");
    return r?'<span class="et-m">'+r+'</span>':''}
  function etapa(titulo,valor,est,det,meta,hip){return '<div'+(hip?' class="et-hip"':'')+'><span class="et-t">'+titulo+'</span><span class="et-v">'+valor+'</span>'+
    '<span><span class="pill '+est[1]+'">'+est[0]+'</span></span><span class="et-d">'+det+'</span>'+etMeta(meta)+'</div>'}
  var cond=pd.condicion==="condicionada_a_confirmar_aplicabilidad";
  var corr=a.corrida_id?String(a.corrida_id).slice(0,8):null,fecha=a.generado_en?corta(a.generado_en):null,
      conf=(typeof a.confianza==="number")?Math.round(a.confianza*100)+"%":null,
      base=(m.prioridad_base!=null&&m.piso!=null)?("P"+m.prioridad_base+" → piso P"+m.piso):null;
  var h='<section class="ase-evol" aria-label="Evolución de la prioridad"><div class="ase-et">'+
    etapa("1 · Cruce",pc?'<span class="pill '+pc[1]+'">'+pc[0]+'</span>':'—',["Oficial","st-ok"],"Prioridad vigente en el panel.",
      [["Fuente","Cruce determinista · RDS"],["Estado",ESTADO[fila.estado]||fila.estado]])+
    etapa("2 · Motor contextual",pm?'<span class="pill '+pm[1]+'">P'+m.prioridad_final+' · '+pm[0]+'</span>':'—',["Sombra","st-warn"],
      "Referencia "+esc(m.version||"")+(m.tipo==="investigacion"?"; de investigación":"")+". No reemplaza la oficial.",
      [["Fuente","Motor contextual · S3"],["Fecha",fecha],["Corrida",corr],["Reglas",m.version],["Base",base],["Aplicabilidad",m.aplicabilidad]])+
    etapa("3 · Con la valoración del agente",'<span class="ase-m">'+(cond?"No se calcula":"Sin escenario calculado")+'</span>',
      cond?["Condicionado","st-warn"]:["Sin escenario","st-off"],
      (cond?"Primero hay que confirmar que la vulnerabilidad aplica. ":"")+"Propuesta: P "+esc(pd.probabilidad==null?"—":pd.probabilidad)+" × I "+esc(pd.impacto==null?"—":pd.impacto)+"; no vinculante.",
      [["Fuente","Bedrock a2 + guard v2.1"],["Fecha",fecha],["Corrida",corr],["Modelo",a.modelo],["Confianza",conf]],true)+
    etapa("4 · Decisión del dueño",'<span class="ase-m">—</span>',["Pendiente","st-off"],"La prioridad oficial solo cambia con una aprobación autenticada y el recálculo del motor.",
      [["Fuente","Flujo de decisión (HITL)"],["Estado","Pendiente"]])+
    '</div>'+
    (m.tipo==="investigacion"?'<p class="ase-nota">Prioridad de <b>investigación</b>: primero hay que confirmar que la vulnerabilidad aplica; después, remediar.</p>':'')+
    (pc&&pm&&fila.prioridad_final!==m.prioridad_final?'<p class="ase-nota">El cruce y el motor difieren porque el motor contextual aún funciona en modo sombra: su valor es una referencia y no reemplaza la prioridad del panel.</p>':'')+
    '<details class="ase-demo"><summary>Ejemplo sintético: cómo cambiaría la prioridad tras una aprobación</summary>'+
    '<p><b>No es un hallazgo real ni una aprobación real.</b> En un caso de laboratorio del equipo del motor, el motor calcula P4 (riesgo residual 2/9). '+
    'Si el dueño aprobara una valoración P = 2 e I = 3, el motor recalcularía <b>P2</b> (riesgo residual 6/9). La prioridad la calcula siempre el motor, nunca el agente.</p></details>'+
    '</section>';
  P["Por qué tiene esta prioridad"]=aseSec("Por qué tiene esta prioridad",a.explicacion?'<p>'+esc(a.explicacion)+'</p>':'');
  /* F: reglas que el motor activó (causantes) y factores que reportó sin verificar; nada inferido por el panel. */
  var mr=a.motor_reglas||{};
  P["Reglas y factores del motor"]=aseSec("Reglas y factores del motor",((mr.razones||[]).length||(mr.advertencias||[]).length)?
    ((mr.razones||[]).length?'<p class="ase-m">Reglas que el motor aplicó (determinista'+(m.version?' · '+esc(m.version):'')+'):</p>'+aseLista(mr.razones,function(x){return '<li><span class="mono">'+esc(x.codigo)+'</span>'+(x.explicacion?': '+esc(x.explicacion):'')+'</li>'}):'')+
    (mr.piso_efectivo?'<p>Piso efectivo <b>P'+esc(mr.piso_efectivo)+'</b>'+(mr.origen_piso?' (origen: '+esc(mr.origen_piso)+')':'')+'.</p>':'')+
    ((mr.advertencias||[]).length?'<p class="ase-m">Factores que el motor recibió sin verificar (no son causas de la prioridad):</p><p>'+mr.advertencias.map(function(x){return '<span class="chip mono">'+esc(x)+'</span>'}).join(" ")+'</p>':''):
    '<p class="ase-m">El documento no trae el detalle de reglas del motor.</p>');
  P["Recomendación de urgencia"]=aseSec("Recomendación de urgencia",'<p><b>'+esc(ASE_REC[r.efectiva]||r.efectiva||"—")+'</b>'+
    (r.propuesta&&r.propuesta!==r.efectiva?' <span class="chip">el modelo propuso: '+esc(ASE_REC[r.propuesta]||r.propuesta)+'</span>':'')+'</p>'+
    (r.justificacion?'<p class="ase-m">'+esc(r.justificacion)+'</p>':''));
  P["Escenario de riesgo"]=aseSec("Escenario de riesgo",(es.amenaza?'<p><b>Amenaza.</b> '+esc(es.amenaza)+'</p>':'')+(es.vector?'<p><b>Vector.</b> '+esc(es.vector)+'</p>':'')+
    (es.proceso?'<p><b>Proceso afectado.</b> '+esc(es.proceso)+'</p>':'')+(es.consecuencia?'<p><b>Consecuencia.</b> '+esc(es.consecuencia)+'</p>':'')+
    ((es.tecnicas||[]).length?'<p>'+es.tecnicas.map(function(t){return '<span class="chip mono">'+esc(t)+'</span>'}).join(" ")+'</p>':''));
  P["Plan de acción propuesto"]=aseSec("Plan de acción propuesto",aseLista(a.plan,function(p){return '<li><span class="chip">'+esc(ASE_TIPO[p.tipo]||p.tipo||"")+'</span> '+esc(p.descripcion)+'</li>'},"ol"));
  P["Mitigación temporal"]=aseSec("Mitigación temporal",a.mitigacion_temporal?'<p>'+esc(a.mitigacion_temporal)+'</p>':'');
  P["Controles sugeridos"]=aseSec("Controles sugeridos",aseLista(a.controles,function(x){return '<li><span class="chip">'+esc(ASE_TIPO[x.tipo]||x.tipo||"")+'</span> '+esc(x.descripcion)+'</li>'}));
  P["Datos por verificar"]=aseSec("Datos por verificar",aseLista(a.datos_a_verificar,function(x){return '<li><span class="mono">'+esc(x.ruta_campo)+'</span>: '+esc(x.motivo)+'</li>'}));
  P["Observaciones para la revisión"]=aseSec("Observaciones para la revisión",aseLista(a.observaciones,function(x){return '<li><span class="mono">'+esc(x.ruta_campo)+'</span>: '+esc(x.observacion)+'</li>'}));
  P["Propuesta para el dueño"]=aseSec("Propuesta para el dueño",'<p>Probabilidad <b>'+esc(pd.probabilidad==null?"—":pd.probabilidad)+'</b> × impacto <b>'+esc(pd.impacto==null?"—":pd.impacto)+'</b> (escala de 1 a 3)</p>'+
    '<p class="ase-m">'+esc(pd.estado==="pendiente_aprobacion_dueno"?"Pendiente de aprobación del dueño":(pd.estado||""))+
    (pd.condicion==="condicionada_a_confirmar_aplicabilidad"?". Condicionada a confirmar que la vulnerabilidad aplica.":"")+'</p>');
  /* L: escenario hipotético. Solo lo emite un simulador determinista autorizado; el panel nunca calcula P1-P4. */
  P["Escenario hipotético (simulador)"]=aseSec("Escenario hipotético (simulador)",'<p><span class="pill st-off">No disponible</span></p><p class="ase-m">No hay un simulador determinista desplegado que emita escenarios. '+
    (cond?'Además, la aplicabilidad no está confirmada, así que este caso no admite escenario numérico. ':'')+
    'El panel no calcula prioridades: la propuesta P×I del agente se muestra arriba como propuesta, no como resultado.</p>');
  P["Revisión humana"]=aseSec("Revisión humana",(rv.requerida?'<p><span class="pill '+(rv.prioridad==="alta"?"st-bad":"st-warn")+'">Requerida · '+esc(rv.prioridad||"")+'</span></p>':'<p>No requerida</p>')+
    aseLista(rv.motivos,function(x){return '<li>'+esc(ASE_MOT[x]||x)+'</li>'}));
  P.pie='<footer class="ase-pie">'+(cx.aprobado?'':'<span class="chip">Modelo de negocio en borrador · '+esc(cx.version||"")+'</span>')+
    (a.vigente===false?'<span class="chip">De una corrida anterior</span>':'')+
    '<span>Modelo '+esc(a.modelo||"—")+(typeof a.confianza==="number"?' · confianza '+Math.round(a.confianza*100)+' %':'')+
    ' · corrida '+esc(String(a.corrida_id||"").slice(0,8))+(a.generado_en?' · '+esc(hace(a.generado_en)):'')+'</span></footer>';
  function g(ks){return ks.map(function(k){return P[k]||""}).join("")}
  return {decidir:h+g(["Recomendación de urgencia","Datos por verificar"]),
    asesoria:g(["Por qué tiene esta prioridad","Escenario de riesgo","Plan de acción propuesto","Mitigación temporal","Controles sugeridos",
      "Observaciones para la revisión","Propuesta para el dueño","Revisión humana","Escenario hipotético (simulador)","pie"]),
    contexto:g(["Reglas y factores del motor"])};
}

/* ---------- resumen semanal (solo lectura; el PDF lo genera el navegador) ---------- */
var REP_IA={escalar:["IA: escalar","esc"],mantener:["IA: mantener",""],revisar_a_la_baja:["IA: revisar a la baja",""]};
function repFecha(iso){if(!iso)return "—";var d=new Date(String(iso).slice(0,10)+"T12:00:00");return isNaN(d)?"—":d.getDate()+" "+MES[d.getMonth()]+" "+d.getFullYear()}
function repDelta(n,menosEsMejor){if(n==null)return '<small>sin comparación aún</small>';if(n===0)return '<small>= vs. semana anterior</small>';
  var malo=menosEsMejor?n>0:n<0;return '<small data-estilo="color:var('+(malo?'--bad':'--ok')+')">'+(n>0?'+':'')+n+' vs. semana anterior</small>'}
function repPlazo(dias,f){if(dias==null)return "—";if(dias<0)return '<span class="venc">Vencido hace '+(-dias)+' d</span>';if(dias===0)return '<span class="venc">Vence hoy</span>';return 'En '+dias+' d <span data-estilo="color:var(--muted)">('+esc(repFecha(f))+')</span>'}
function repPill(p){var x=PRIO[p]||["Sin prioridad","st-off"];return '<span class="pill '+x[1]+'">'+x[0]+'</span>'}
function repIA(r){var x=REP_IA[r];return x?'<span class="rep-ia '+x[1]+'">'+x[0]+'</span>':'<span data-estilo="color:var(--muted)">—</span>'}
function repTendencia(serie){
  serie=(serie||[]).slice(-14);if(!serie.length)return '<p class="empty">Aún no hay fotos diarias suficientes.</p>';
  var W=520,H=150,pad=22,bw=(W-pad)/serie.length,max=Math.max.apply(null,serie.map(function(d){return (+d.criticas||0)+(+d.altas||0)+(+d.medias||0)+(+d.bajas||0)}).concat([1]));
  var barras=serie.map(function(d,i){var y=H-18,x=pad+i*bw+2,out="";
    [["criticas",1],["altas",2],["medias",3],["bajas",4]].forEach(function(k){var v=+d[k[0]]||0,h=v/max*(H-30);if(h>0){y-=h;out+='<rect x="'+x.toFixed(1)+'" y="'+y.toFixed(1)+'" width="'+(bw-4).toFixed(1)+'" height="'+h.toFixed(1)+'" fill="'+PRIO[k[1]][2]+'"/>'}});
    if(i%2===0||i===serie.length-1)out+='<text x="'+(x+(bw-4)/2).toFixed(1)+'" y="'+(H-4)+'" font-size="9" text-anchor="middle" fill="currentColor" opacity=".7">'+esc(repFecha(d.dia).split(" ").slice(0,2).join(" "))+'</text>';
    return out}).join("");
  var tot=serie[serie.length-1],tt=(+tot.criticas||0)+(+tot.altas||0)+(+tot.medias||0)+(+tot.bajas||0);
  return '<svg viewBox="0 0 '+W+' '+H+'" width="100%" role="img" aria-label="Hallazgos abiertos por prioridad en los últimos '+serie.length+' días; hoy '+tt+'">'+
    '<text x="0" y="10" font-size="9" fill="currentColor" opacity=".7">'+max+'</text><line x1="'+pad+'" x2="'+W+'" y1="'+(H-18)+'" y2="'+(H-18)+'" stroke="currentColor" opacity=".25"/>'+barras+'</svg>'+
    '<div class="rep-ley">'+[1,2,3,4].map(function(p){return '<span><i data-estilo="background:'+PRIO[p][2]+'"></i>'+PRIO[p][0]+'</span>'}).join("")+'</div>'}
function repHtml(r){
  var P=r.postura||{},pz=r.plazos||{},k=r.kev||{},m=r.movimiento||{},a=r.agente||{},pp=P.por_prioridad||{},per=r.periodo||{};
  var tot=P.abiertos||0;
  var dist='<div class="stack" role="img" aria-label="Distribución por prioridad">'+[1,2,3,4].filter(function(p){return +pp[p]>0}).map(function(p){return '<div data-estilo="flex:'+(+pp[p])+';background:'+PRIO[p][2]+'"></div>'}).join("")+'</div>'+
    '<ul class="list">'+[1,2,3,4].map(function(p){return '<li><span class="pill '+PRIO[p][1]+'">'+PRIO[p][0]+'</span><span class="t"></span><b data-estilo="font-variant-numeric:tabular-nums">'+(+pp[p]||0)+'</b><span data-estilo="color:var(--muted);width:40px;text-align:right">'+(tot?Math.round((+pp[p]||0)/tot*100):0)+'%</span></li>'}).join("")+'</ul>';
  var procesos=(r.procesos||[]).length?'<div class="proc-list">'+
      r.procesos.map(function(p){
        var sig=[(+p.cves||0)+' CVE'+((+p.cves===1)?'':'s'),p.kev?'KEV':'',p.vencido?'plazo vencido':''].filter(Boolean).join(" · ");
        var ia=p.escalar?'<span class="rep-ia esc">IA: escalar ('+p.escalar+')</span>':'<span class="rep-ia">IA: mantener</span>';
        return '<article class="proc-item"><p class="proc-head"><b>'+esc(p.proceso)+'</b> '+repPill(p.prioridad)+'</p>'+
          '<p class="proc-sig">'+esc(sig)+' &nbsp;·&nbsp; '+ia+'</p>'+
          (p.consecuencia?'<p class="proc-cons">'+esc(p.consecuencia)+'</p>':'')+'</article>'}).join("")+'</div>'
    :'<p class="empty">'+(a.disponible?'El agente no ha asesorado hallazgos abiertos en los últimos 7 días.':'El análisis del agente no está disponible en este momento.')+'</p>';
  var top=(r.top||[]).length?'<table><thead><tr><th scope="col">Vulnerabilidad</th><th scope="col">Prioridad</th><th scope="col">Plazo</th><th scope="col">Sistemas afectados</th><th scope="col">IA</th></tr></thead><tbody>'+
      r.top.map(function(x){var extra=x.n_activos>(x.activos||[]).length?' y '+(x.n_activos-x.activos.length)+' más':'';
        return '<tr><td class="mono"><b>'+esc(x.cve)+'</b>'+(x.kev?' <span class="venc">KEV</span>':'')+(x.internet?' <span data-estilo="color:var(--muted)">· internet</span>':'')+'</td><td>'+repPill(x.prioridad)+'</td><td class="n">'+repPlazo(x.dias,x.fecha_limite)+'</td><td>'+esc((x.activos||[]).join(", "))+esc(extra)+'</td><td>'+repIA(x.ia)+'</td></tr>'}).join("")+'</tbody></table>'
    :'<p class="empty">No hay vulnerabilidades abiertas.</p>';
  var rc=a.recomendaciones||{};
  return '<header class="rep-h"><div><b>Lyft · Threat Intelligence</b><h2>Resumen semanal</h2><p>Semana '+esc(per.semana||"")+' · del '+esc(repFecha(per.desde))+' al '+esc(repFecha(per.hasta))+'</p></div><div class="rep-conf">CONFIDENCIAL<br>Uso interno · no distribuir</div></header>'+
    '<section class="rep-kpis" aria-label="Indicadores clave">'+
      '<div class="rep-k"><span>Hallazgos abiertos</span><b>'+tot+'</b>'+repDelta(P.cambio_abiertos,true)+'</div>'+
      '<div class="rep-k'+((+pp[1])?' mal':'')+'"><span>Prioridad crítica</span><b>'+(+pp[1]||0)+'</b>'+repDelta(P.cambio_criticas,true)+'</div>'+
      '<div class="rep-k'+(pz.vencidos?' mal':'')+'"><span>Dentro de plazo</span><b>'+(pz.pct_en_plazo==null?'—':pz.pct_en_plazo+'%')+'</b><small>'+(pz.vencidos?pz.vencidos+' vencido'+(pz.vencidos===1?'':'s')+' · el más antiguo: '+pz.max_dias_vencido+' d':'sin vencidos')+'</small></div>'+
      '<div class="rep-k'+(k.cves?' mal':'')+'"><span>Explotación activa (CISA KEV)</span><b>'+(+k.cves||0)+'</b><small>CVE · '+(+k.produccion||0)+' en producción</small></div>'+
    '</section>'+
    '<div class="rep-2"><section class="rep-sec"><h3>Tendencia de hallazgos abiertos (14 días)</h3>'+repTendencia(r.serie)+'</section>'+
      '<section class="rep-sec"><h3>Distribución actual</h3>'+dist+
        '<div class="rep-mov" aria-label="Movimiento de la semana"><div><b>'+(+m.nuevos||0)+'</b><span>nuevos</span></div><div><b>'+(+m.cerrados||0)+'</b><span>cerrados</span></div><div><b>'+(+m.reabiertos||0)+'</b><span>reabiertos</span></div></div>'+
        '<p data-estilo="margin:10px 0 0;font-size:12.5px"><b>'+(+r.decisiones_pendientes||0)+'</b> hallazgos esperan la decisión del dueño del activo.</p></section></div>'+
    '<section class="rep-sec"><h3>Riesgo por proceso de negocio <span class="chip">Análisis del agente de IA · no vinculante</span></h3>'+procesos+'</section>'+
    '<section class="rep-sec"><h3>Vulnerabilidades más urgentes</h3>'+top+'</section>'+
    '<footer class="rep-f"><b>Gobierno.</b> La prioridad oficial la calcula el cruce determinista y el motor contextual; la IA (Claude en Amazon Bedrock) explica y propone, pero no cambia prioridades ni estados: decide el dueño de cada activo. '+
      (a.disponible?'Esta semana el agente asesoró <b>'+(+a.casos_semana||0)+'</b> casos (recomendaciones vigentes: escalar '+(+rc.escalar||0)+' · mantener '+(+rc.mantener||0)+' · revisar a la baja '+(+rc.revisar_a_la_baja||0)+'), con un costo estimado de <b>USD '+(a.costo_estimado_usd==null?'—':Number(a.costo_estimado_usd).toFixed(2))+'</b>. ':'')+
      'Generado el '+esc(repFecha(per.generado_en))+' desde el panel LTI. Documento confidencial: contiene el estado de vulnerabilidades sin corregir.</footer>'}
function viewReporte(){
  main.innerHTML='<div class="top solo-pantalla"><div><h1>Resumen semanal</h1><p>Vista semanal para dirección. Usa «Descargar PDF» y elige «Guardar como PDF».</p></div>'+
    '<div class="acts">'+(DEMO?'<span class="chip">Datos de ejemplo</span>':'')+'<button class="iconbtn" id="rep-act" title="Actualizar" aria-label="Actualizar">'+IC.refresh+'</button>'+
    '<button class="btn pri" id="rep-pdf" disabled>Descargar PDF</button></div></div><article class="rep" id="rep" aria-busy="true"><p class="empty">Preparando el reporte…</p></article>';
  $("#rep-act").addEventListener("click",viewReporte);
  var n=++corridaN;
  api("reporte-semanal").then(function(r){
    if(n!==corridaN||!$("#rep"))return;
    var el=$("#rep");el.innerHTML=repHtml(r||{});el.removeAttribute("aria-busy");
    var b=$("#rep-pdf");b.disabled=false;b.addEventListener("click",function(){
      var t=document.title;document.title="Resumen_semanal_LTI_"+String((r.periodo||{}).semana||"semana").replace(/[^0-9A-Za-z-]/g,"");
      window.print();setTimeout(function(){document.title=t},500)});
  },function(e){if(n!==corridaN||!$("#rep"))return;$("#rep").innerHTML='<p class="empty">No se pudo preparar el reporte: '+esc(e&&e.message||"error")+'</p>'})
}
function esAdmin(){return !!(AUTH&&(AUTH.grupos||[]).indexOf("admin")>=0)}

/* ---------- usuarios del panel (solo lectura, solo admin) ---------- */
// Modelo de grupos del panel: solo admin (acceso total) y lectura (solo ve). grpPill muestra
// el nombre crudo si apareciera cualquier otro grupo, sin romper la lista.
var GRP_LABEL={admin:"Administrador",lectura:"Lectura"};
function grpPill(g){return '<span class="grp-pill '+esc(g)+'">'+esc(GRP_LABEL[g]||g)+'</span>'}
var USR_NOTA='Las altas, cambios de grupo y bajas los realiza un administrador mediante el procedimiento documentado, que queda registrado en CloudTrail.';
function viewUsuarios(){
  if(!esAdmin()){main.innerHTML='<div class="top"><div><h1>Usuarios del panel</h1></div></div><p class="empty">Solo los administradores pueden ver esta sección.</p>';return}
  main.innerHTML='<div class="top"><div><h1>Usuarios del panel</h1><p>Lista de solo lectura de las cuentas y sus privilegios.</p></div>'+(DEMO?'<div class="acts"><span class="chip">Datos de ejemplo</span></div>':'')+'</div><p class="empty">Cargando…</p>';
  api("sistema/usuarios").then(function(d){
    var items=d.items||[];
    main.innerHTML='<div class="top"><div><h1>Usuarios del panel</h1><p>Lista de solo lectura de las cuentas y sus privilegios.</p></div>'+(DEMO?'<div class="acts"><span class="chip">Datos de ejemplo</span></div>':'')+'</div>'+
      '<div data-estilo="max-width:900px"><p class="usrs-nota">'+esc(USR_NOTA)+'</p>'+
      '<p data-estilo="font-size:13.5px;color:var(--muted);margin:0 0 10px">'+items.length+' usuario'+(items.length===1?'':'s')+'</p>'+
      '<div class="usrs-tbl"><table><thead><tr><th>Correo</th><th>Usuario</th><th>Grupo</th><th>Estado</th><th>MFA</th><th>Alta</th></tr></thead><tbody>'+
      items.map(function(u){return '<tr><td>'+esc(u.correo)+'</td><td class="mono" data-estilo="font-size:12.5px">'+esc(u.username)+'</td>'+
        '<td>'+((u.grupos||[]).length?(u.grupos).map(grpPill).join(""):'<span data-estilo="color:var(--muted)">—</span>')+'</td>'+
        '<td>'+(u.habilitado?'<span class="pill st-ok">Activo</span>':'<span class="pill st-off">Deshabilitado</span>')+(u.estado&&u.estado!=="CONFIRMED"?'<br><span data-estilo="color:var(--muted);font-size:11.5px">'+esc(u.estado)+'</span>':'')+'</td>'+
        '<td>'+(u.mfa?'Sí':'No')+'</td>'+
        '<td data-estilo="color:var(--muted);font-size:12.5px">'+esc(corta(u.creado))+'</td></tr>'}).join("")+
      '</tbody></table></div></div>';
  },function(e){main.innerHTML='<div class="top"><div><h1>Usuarios del panel</h1></div></div><p class="empty">'+esc(e.message)+'<br><button class="btn sm" data-estilo="margin-top:10px" id="ru">Reintentar</button></p>';var rb=document.getElementById("ru");if(rb)rb.addEventListener("click",viewUsuarios)});
}

/* ---------- bandeja human-in-the-loop (solo lectura) ---------- */
var EST_CLS={pendiente_aprobacion_dueno:"st-warn",confirmado:"st-off",en_remediacion:"st-off",remediado:"st-ok",falso_positivo:"st-off",riesgo_aceptado:"st-off"};
var BAND_NOTA='Las decisiones (confirmar, marcar falso positivo, aceptar riesgo o remediar) las registra el dueño autenticado por el procedimiento del flujo; el panel solo las consulta. Cada decisión queda en la bitácora inmutable de la base.';
function prioPill(n){return n?'<span class="pill pr'+n+'">P'+n+'</span>':'<span class="pill st-off">Sin prioridad</span>'}
function estPill(e){return '<span class="pill '+(EST_CLS[e]||"st-off")+'">'+esc(ESTADO[e]||e||"—")+'</span>'}
function viewBandeja(){
  main.innerHTML='<div class="top"><div><h1>Bandeja de decisiones</h1><p>Flujo de aprobación de hallazgos (solo lectura).</p></div>'+(DEMO?'<div class="acts"><span class="chip">Datos de ejemplo</span></div>':'')+'</div><p class="empty">Cargando…</p>';
  api("bandeja").then(function(d){
    var orden=d.estados_orden||[],pe=d.por_estado||{},items=d.items||[],decs=d.decisiones||[];
    var resumen=orden.map(function(e){var n=pe[e]||0;return '<div class="band-card'+(e==="pendiente_aprobacion_dueno"&&n?" band-urg":"")+'"><span class="band-n">'+n+'</span><span class="band-e">'+esc(ESTADO[e]||e)+'</span></div>'}).join("");
    var filas=items.length?items.map(function(h){
      var plazo=h.fecha_limite?corta(h.fecha_limite):"—",venc=h.fecha_limite&&String(h.fecha_limite).slice(0,10)<new Date().toISOString().slice(0,10);
      var dec=h.decidido_en?esc(h.decidido_por||"—")+' · '+corta(h.decidido_en):'<span data-estilo="color:var(--muted)">Sin decisiones</span>';
      return '<tr><td>'+prioPill(h.prioridad_final)+'</td><td class="mono" data-estilo="font-size:12.5px">'+esc(h.cve)+(h.en_kev?' <span class="chip">KEV</span>':'')+'</td>'+
        '<td>'+esc(h.activo||h.activo_codigo||"—")+'<br><span data-estilo="color:var(--muted);font-size:11.5px">'+esc(h.activo_codigo||"")+'</span></td>'+
        '<td>'+estPill(h.estado)+'</td>'+
        '<td'+(venc?' data-estilo="color:var(--bad)"':'')+'>'+plazo+'</td>'+
        '<td data-estilo="font-size:12.5px">'+dec+'</td></tr>'}).join(""):
      '<tr><td colspan="5" class="empty" data-estilo="padding:18px">No hay hallazgos abiertos.</td></tr>';
    var bitacora=decs.length?decs.map(function(x){
      return '<li><div class="band-tl-top">'+estPill(x.estado_anterior)+' <span class="band-arr">→</span> '+estPill(x.estado_nuevo)+
        '<span class="band-tl-meta">'+esc(x.decidido_por||"—")+' · '+corta(x.decidido_en)+(x.vence_en?' · vence '+corta(x.vence_en):'')+'</span></div>'+
        (x.justificacion?'<p class="band-just">'+esc(x.justificacion)+'</p>':'')+
        '<p class="band-hid mono">'+esc(String(x.hallazgo_id).slice(0,8))+'</p></li>'}).join(""):
      '<li class="empty">Aún no hay decisiones registradas.</li>';
    main.innerHTML='<div class="top"><div><h1>Bandeja de decisiones</h1><p>Flujo de aprobación de hallazgos (solo lectura).</p></div>'+(DEMO?'<div class="acts"><span class="chip">Datos de ejemplo</span></div>':'')+'</div>'+
      '<div data-estilo="max-width:1040px"><p class="usrs-nota">'+esc(BAND_NOTA)+'</p>'+
      '<div class="band-cards">'+resumen+'</div>'+
      '<h3 class="band-h">Hallazgos abiertos por estado</h3>'+
      '<div class="usrs-tbl"><table><thead><tr><th>Prioridad</th><th>CVE</th><th>Activo</th><th>Estado</th><th>Plazo</th><th>Última decisión</th></tr></thead><tbody>'+filas+'</tbody></table></div>'+
      '<h3 class="band-h">Bitácora de decisiones</h3><ul class="band-tl">'+bitacora+'</ul>'+
      '</div>';
  },function(e){main.innerHTML='<div class="top"><div><h1>Bandeja de decisiones</h1></div></div><p class="empty">'+esc(e.message)+'<br><button class="btn sm" data-estilo="margin-top:10px" id="rb">Reintentar</button></p>';var rb=document.getElementById("rb");if(rb)rb.addEventListener("click",viewBandeja)});
}

/* ---------- matriz de transición de prioridad (solo lectura) ---------- */
var TRAN_NOTA='Clasificación oficial (panel) frente a la del motor contextual, que funciona en modo sombra: es un cambio de clasificación, no una remediación ni una prioridad oficial nueva. Los hallazgos sin valoración del motor se cuentan como «no comparable».';
function viewTransiciones(){
  main.innerHTML='<div class="top"><div><h1>Matriz de transición</h1><p>Prioridad oficial → motor contextual (sombra).</p></div>'+(DEMO?'<div class="acts"><span class="chip">Datos de ejemplo</span></div>':'')+'</div><p class="empty">Cargando…</p>';
  api("transiciones").then(function(d){
    var m={},items=d.items||[];(d.matriz||[]).forEach(function(c){m[c.oficial+"-"+c.motor]=c.n});
    function colTotal(b){return [1,2,3,4].reduce(function(s,a){return s+(m[a+"-"+b]||0)},0)}
    function rowTotal(a){return [1,2,3,4].reduce(function(s,b){return s+(m[a+"-"+b]||0)},0)}
    var celdas="";
    [1,2,3,4].forEach(function(a){
      celdas+='<tr><th class="tran-rh"><span class="pill pr'+a+'">P'+a+'</span></th>';
      [1,2,3,4].forEach(function(b){
        var n=m[a+"-"+b]||0,cls=b<a?"tran-esc":b>a?"tran-red":"tran-eq";
        celdas+='<td class="tran-cel '+(n?cls+" tran-click":"tran-cero")+'"'+(n?' data-of="'+a+'" data-mo="'+b+'" role="button" tabindex="0" title="Oficial P'+a+' → Motor P'+b+': '+n+'"':'')+'>'+(n||'·')+'</td>';
      });
      celdas+='<td class="tran-tot">'+rowTotal(a)+'</td></tr>';
    });
    var pie='<tr><th class="tran-rh">Σ motor</th>'+[1,2,3,4].map(function(b){return '<td class="tran-tot">'+colTotal(b)+'</td>'}).join("")+'<td class="tran-tot">'+(d.comparables||0)+'</td></tr>';
    var resumen=[["Escalaciones",d.escalaciones,"tran-esc"],["Sin cambio",d.sin_cambio,"tran-eq"],["Reducciones",d.reducciones,"tran-red"],["No comparable",d.no_comparable,"tran-cero"]]
      .map(function(x){var nc=x[0]==="No comparable"&&x[1];return '<div class="tran-k '+x[2]+(nc?" tran-click-nc":"")+'"'+(nc?' role="button" tabindex="0"':'')+'><span class="tran-kn">'+(x[1]||0)+'</span><span class="tran-kl">'+x[0]+'</span></div>'}).join("");
    main.innerHTML='<div class="top"><div><h1>Matriz de transición</h1><p>Prioridad oficial → motor contextual (sombra).</p></div>'+(DEMO?'<div class="acts"><span class="chip">Datos de ejemplo</span></div>':'')+'</div>'+
      '<div data-estilo="max-width:720px"><p class="usrs-nota">'+esc(TRAN_NOTA)+'</p>'+
      '<div class="tran-ks">'+resumen+'</div>'+
      '<p data-estilo="font-size:13px;color:var(--muted);margin:4px 0 12px">'+(d.comparables||0)+' comparables de '+(d.total||0)+' hallazgos abiertos'+(d.no_comparable?' · '+d.no_comparable+' sin valoración del motor':'')+'.</p>'+
      '<div class="usrs-tbl"><table class="tran-t"><thead><tr><th></th><th colspan="4" class="tran-cap">Motor contextual (sombra)</th><th></th></tr>'+
      '<tr><th class="tran-rh">Oficial ↓</th><th><span class="pill pr1">P1</span></th><th><span class="pill pr2">P2</span></th><th><span class="pill pr3">P3</span></th><th><span class="pill pr4">P4</span></th><th class="tran-tot">Σ</th></tr></thead>'+
      '<tbody>'+celdas+pie+'</tbody></table></div>'+
      '<p data-estilo="font-size:12px;color:var(--muted);margin-top:10px"><span class="tran-leg tran-esc"></span> escaló (más urgente) &nbsp; <span class="tran-leg tran-eq"></span> sin cambio &nbsp; <span class="tran-leg tran-red"></span> bajó (menos urgente)</p>'+
      '<div id="tran-det"><p class="empty" data-estilo="padding:14px">Elige una celda (o «No comparable») para ver sus hallazgos.</p></div>'+
      '</div>';
    function pintarDet(of,mo,nc){
      var det=document.getElementById("tran-det");if(!det)return;
      var lista=nc?items.filter(function(it){return it.oficial==null||it.motor==null}):items.filter(function(it){return it.oficial===of&&it.motor===mo});
      var tit=nc?'No comparables ('+lista.length+')':'Oficial P'+of+' → Motor P'+mo+' ('+lista.length+')';
      if(!lista.length){det.innerHTML='<h3 class="band-h">'+esc(tit)+'</h3><p class="empty">Sin hallazgos en esta celda.</p>';return}
      det.innerHTML='<h3 class="band-h">'+esc(tit)+'</h3><div class="usrs-tbl"><table><thead><tr><th>CVE</th><th>Activo</th><th>Transición</th><th>Estado</th></tr></thead><tbody>'+
        lista.map(function(it,i){var tr=(it.oficial!=null&&it.motor!=null)?('P'+it.oficial+'→P'+it.motor):(it.oficial!=null?('P'+it.oficial+'→—'):'—→P'+it.motor);
          return '<tr class="tran-row" data-i="'+i+'" tabindex="0" role="button" title="Abrir asesoría"><td class="mono" data-estilo="font-size:12.5px">'+esc(it.cve)+(it.en_kev?' <span class="chip">KEV</span>':'')+'</td>'+
            '<td>'+esc(it.activo||it.activo_codigo||"—")+'</td><td class="mono">'+tr+'</td><td>'+estPill(it.estado)+'</td></tr>'}).join("")+
        '</tbody></table></div><p data-estilo="font-size:12px;color:var(--muted);margin-top:6px">Haz clic en un hallazgo para ver su asesoría y las 4 etapas.</p>';
      det.querySelectorAll(".tran-row").forEach(function(row){var it=lista[+row.dataset.i];
        function abrir(){abrirAsesoria({id:it.id,cve:it.cve,activo_codigo:it.activo_codigo,prioridad_final:it.oficial,estado:it.estado},row)}
        row.addEventListener("click",abrir);row.addEventListener("keydown",function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();abrir()}});
      });
    }
    main.querySelectorAll(".tran-click").forEach(function(c){
      function sel(){main.querySelectorAll(".tran-click,.tran-click-nc").forEach(function(x){x.classList.remove("tran-on")});c.classList.add("tran-on");pintarDet(+c.dataset.of,+c.dataset.mo,false)}
      c.addEventListener("click",sel);c.addEventListener("keydown",function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();sel()}});
    });
    main.querySelectorAll(".tran-click-nc").forEach(function(c){
      function sel(){main.querySelectorAll(".tran-click,.tran-click-nc").forEach(function(x){x.classList.remove("tran-on")});c.classList.add("tran-on");pintarDet(null,null,true)}
      c.addEventListener("click",sel);c.addEventListener("keydown",function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();sel()}});
    });
  },function(e){main.innerHTML='<div class="top"><div><h1>Matriz de transición</h1></div></div><p class="empty">'+esc(e.message)+'<br><button class="btn sm" data-estilo="margin-top:10px" id="rt">Reintentar</button></p>';var rt=document.getElementById("rt");if(rt)rt.addEventListener("click",viewTransiciones)});
}

/* ---------- catálogo analítico: A (contexto e indicadores), B (antes/después), C (cola), Q (evidencia) ----------
   Unidad: HALLAZGO (no CVE ni activo). Tres autoridades que nunca se mezclan: oficial (cruce, RDS), motor (sombra, S3)
   y asesoría (Bedrock aceptada por guard, no vinculante). Lo que no tiene documento del motor es «sin evaluación»:
   nunca P4, cero ni evidencia negativa. Todo texto se escapa con esc(). El panel no escribe nada. */
var CAT_DIM=[["kev","KEV"],["exposicion","Exposición"],["inventario","Inventario"],["despliegue","Despliegue"],["nvd_cvss","NVD / CVSS"],["impacto","Impacto CIA"],["aplicabilidad","Aplicabilidad"]];
var CAT_EV={sin_verificar:["Sin verificar","ev-sv"],sin_advertencia:["Sin advertencia del motor","ev-sa"],confirmada:["Confirmada","ev-ok"],sin_confirmar:["Sin confirmar","ev-sc"],no_aplica:["No aplica","ev-na"],desconocida:["Desconocida","ev-sa"],sin:["Sin evaluación del motor","ev-se"]};
var CAT_AP={confirmada:"Confirmada",sin_confirmar:"Sin confirmar",no_aplica:"No aplica",desconocida:"Desconocida"};
var CAT_REC={escalar:"Escalar",mantener:"Mantener",revisar_a_la_baja:"Revisar a la baja"};
var CAT_CAMBIO={sube:"↑ más urgente",baja:"↓ menos urgente",igual:"= sin cambio"};
var CAT_FILTROS=["of","mo","cambio","kev","ap","rec","rev","ev","na","act","q","orden","pi","val","acc","dueno","comp","est","vista"];
/* Listas predefinidas de «Revisar»: lo que el equipo mira cada día, con su conteo. 'vista' no es un filtro de datos. */
var VISTAS=[["mios","Mis hallazgos",function(it,yo){return !!(yo&&it.dueno_id&&String(it.dueno_id)===String(yo.id))}],
  ["todos","Todos abiertos",function(){return true}],
  ["cambio","Cambió de clasificación",function(it){return it.cambio==="sube"||it.cambio==="baja"}],
  ["revision","Piden revisión humana",function(it){return !!(it.agente&&it.agente.revision_requerida)}],
  ["sin_asesoria","Sin asesoría",function(it){return !it.agente}],
  ["decididos","Decisiones recientes",null]];
function catComp(it){return [it.vendor,it.producto,it.version].map(function(x){return x==null?"":String(x)}).join(" · ")}
function catVal(it){return it.agente&&it.agente.valoracion?it.agente.valoracion.estado:"sin"}
function catParams(){var q=RUTA_Q||(location.hash.split("?")[1]||""),f={};q.split("&").forEach(function(kv){if(!kv)return;var i=kv.indexOf("="),k=decodeURIComponent(i<0?kv:kv.slice(0,i)),v=i<0?"":decodeURIComponent(kv.slice(i+1));if(CAT_FILTROS.indexOf(k)>=0&&v!=="")f[k]=v});return f}
function catEnlace(f){var q=Object.keys(f||{}).filter(function(k){return f[k]!==""&&f[k]!=null}).map(function(k){return encodeURIComponent(k)+"="+encodeURIComponent(f[k])}).join("&");return "#revisar"+(q?"?"+q:"")}
function catEvEstado(it,dim){return it.evidencia?(it.evidencia[dim]||"desconocida"):"sin"}
function catFiltrar(items,f){
  return items.filter(function(it){
    var po=it.prioridad_oficial,pm=it.motor?it.motor.prioridad:null,ag=it.agente;
    if(f.of&&(f.of==="sin"?po!=null:String(po)!==f.of))return false;
    if(f.mo&&(f.mo==="sin"?pm!=null:String(pm)!==f.mo))return false;
    if(f.cambio&&(f.cambio==="nc"?it.cambio!=null:it.cambio!==f.cambio))return false;
    if(f.kev&&(f.kev==="1")!==!!it.en_kev)return false;
    if(f.ap&&catEvEstado(it,"aplicabilidad")!==f.ap)return false;
    if(f.rec&&(f.rec==="sin"?!!ag:f.rec==="con"?!ag:!ag||ag.recomendacion!==f.rec))return false;
    if(f.rev==="1"&&!(ag&&ag.revision_requerida))return false;
    if(f.ev){var x=f.ev.split(".");if(catEvEstado(it,x[0])!==x[1])return false}
    if(f.na==="0"&&it.no_aplica)return false;
    if(f.act&&it.activo_codigo!==f.act)return false;
    if(f.val&&catVal(it)!==f.val)return false;
    if(f.pi){var v=ag&&ag.valoracion;if(!v||v.estado!=="valida"||(v.p+"."+v.i)!==f.pi)return false}
    if(f.acc){var a=ag&&ag.acciones,tp=f.acc.split(".");if(!a||!(a[tp[0]]||{})[tp[1]])return false}
    if(f.dueno&&(f.dueno==="sin"?!!it.dueno:it.dueno!==f.dueno))return false;
    if(f.comp&&catComp(it)!==f.comp)return false;
    if(f.est&&it.estado!==f.est)return false;
    if(f.q){var t=f.q.toLowerCase();if(String(it.cve||"").toLowerCase().indexOf(t)<0&&String(it.activo_codigo||"").toLowerCase().indexOf(t)<0&&String(it.activo||"").toLowerCase().indexOf(t)<0)return false}
    return true});
}
function catUnicos(items,k){var o={};items.forEach(function(it){if(it[k]!=null)o[it[k]]=1});return Object.keys(o).length}
function catCtx(m){
  if(!m)return "";
  var c=(m.corridas||[])[0];
  return (m.muestra?'<p class="ctx-aviso"><b>Muestra de ejemplo:</b> '+esc(m.muestra)+'.</p>':'')+
    (m.agente_error?'<p class="ctx-aviso">'+esc(m.agente_error)+'.</p>':'')+
    (m.truncado?'<p class="ctx-aviso">Se muestran los primeros '+m.tope+' hallazgos; las cifras de esta vista no son el universo completo.</p>':'')+
    '<p class="ctx"><span>Ámbito: <b>tenant Lyft · hallazgos abiertos</b></span>'+
    '<span>Oficial: <b>'+esc(m.fuentes&&m.fuentes.oficial||"RDS")+'</b></span>'+
    '<span>Motor: <span class="chip">sombra · no oficial</span> '+m.con_motor+' de '+m.total+' con evaluación (últimos '+m.ventana_dias+' días)</span>'+
    (c?'<span>Última corrida del motor/agente: <b class="mono">'+esc(String(c.corrida_id).slice(0,8))+'</b> · '+esc(cuando(c.ultimo))+'</span>':'<span>Sin corridas del motor en la ventana</span>')+
    '<span>Consultado: '+esc(cuando(m.generado_en))+'</span></p>';
}
function prioTxt(n){return n?'<span class="pill pr'+n+'">P'+n+'</span>':'<span class="pill st-off">Sin dato</span>'}
function viewHallazgos(){
  var tit='<div class="top"><div><h1>Revisar</h1><p>Elige una lista, abre un hallazgo y avanza con «Siguiente» (o las teclas J y K) sin cerrar la ficha.</p></div>'+(DEMO?'<div class="acts"><span class="chip">Datos de ejemplo</span></div>':'')+'</div>';
  main.innerHTML=tit+'<p class="empty">Cargando…</p>';
  Promise.all([api("catalogo"),api("yo").catch(function(){return {usuario:null}}),api("bandeja").catch(function(){return null})]).then(function(rs){
    var d=rs[0],yo=(rs[1]||{}).usuario,bj=rs[2];
    var items=d.items||[],m=d.meta||{},f=catParams();
    var filtrosDatos=Object.keys(f).filter(function(k){return k!=="vista"});
    var vista=f.vista||(filtrosDatos.length?"todos":(items.some(function(it){return VISTAS[0][2](it,yo)})?"mios":"todos"));
    var VV={};VISTAS.forEach(function(v){VV[v[0]]=v});
    function cuenta(v){return v[0]==="decididos"?((bj&&bj.decisiones)||[]).length:items.filter(function(it){return v[2](it,yo)}).length}
    var activos=items.map(function(it){return it.activo_codigo}).filter(function(v,i,a){return v&&a.indexOf(v)===i}).sort();
    function sel(k,etq,ops){return '<label>'+etq+'<select class="sel" data-f="'+k+'"><option value="">Todos</option>'+ops.map(function(o){return opt(o[0],o[1],f[k]===o[0])}).join("")+'</select></label>'}
    var P=[["1","P1"],["2","P2"],["3","P3"],["4","P4"]];
    var evOps=[];CAT_DIM.forEach(function(x){(x[0]==="aplicabilidad"?["sin_confirmar","confirmada","no_aplica","desconocida","sin"]:["sin_verificar","sin_advertencia","sin"]).forEach(function(e){evOps.push([x[0]+"."+e,x[1]+": "+CAT_EV[e][0].toLowerCase()])})});
    var mas=filtrosDatos.filter(function(k){return k!=="q"}).length;
    main.innerHTML=tit+
      '<div class="vistas" role="tablist" aria-label="Listas">'+VISTAS.map(function(v){var n=cuenta(v);
        return '<a role="tab" href="'+esc(catEnlace({vista:v[0]}))+'" class="vista'+(v[0]===vista?' on':'')+'" aria-selected="'+(v[0]===vista)+'">'+v[1]+' <b>'+n+'</b></a>'}).join("")+'</div>'+
      (vista==="mios"&&!yo?'<p class="ctx-aviso">Tu cuenta no está registrada como dueña de activos en el inventario: esta lista estará vacía.</p>':'')+
      '<details class="cat-mas"'+(mas?' open':'')+'><summary>Más filtros'+(mas?' ('+mas+' activos)':'')+' · alcance y fuentes</summary>'+catCtx(m)+
      '<div class="cat-f" role="group" aria-label="Filtros">'+
        '<label>Buscar<input id="cat-q" type="search" placeholder="CVE o activo" value="'+esc(f.q||"")+'"></label>'+
        sel("of","Oficial (cruce)",P.concat([["sin","Sin dato"]]))+
        sel("mo","Motor (sombra)",P.concat([["sin","Sin evaluación"]]))+
        sel("cambio","Cambio",[["sube","Más urgente"],["baja","Menos urgente"],["igual","Sin cambio"],["nc","No comparable"]])+
        sel("kev","KEV (catálogo CISA)",[["1","Sí"],["0","No"]])+
        sel("rec","Asesoría",[["con","Con asesoría"],["escalar","Escalar"],["mantener","Mantener"],["revisar_a_la_baja","Revisar a la baja"],["sin","Sin asesoría"]])+
        sel("rev","Revisión humana",[["1","Requerida"]])+
        sel("ev","Evidencia",evOps)+
        sel("act","Activo",activos.map(function(a){return [a,a]}))+
        sel("na","«No aplica»",[["0","Excluir"]])+
        sel("orden","Orden",[["mo","Motor (sombra), rotulado"]])+
        (filtrosDatos.length?'<a class="btn sm" href="'+esc(catEnlace({vista:vista}))+'">Quitar filtros</a>':'')+
      '</div></details>'+(function(){var et={pi:"P×I",val:"Valoración",acc:"Acción",dueno:"Dueño",comp:"Componente",est:"Estado"},xs=Object.keys(et).filter(function(k){return f[k]});
        return xs.length?'<p class="ctx">Filtros desde el panel: '+xs.map(function(k){return '<span class="chip">'+et[k]+': '+esc(f[k]==="sin"?"sin dato":f[k])+'</span>'}).join(" ")+'</p>':''})()+'<div id="cat-cuerpo"></div>';
    function pintar(){
      var cuerpo0=$("#cat-cuerpo");
      if(vista==="decididos"){
        var ds=(bj&&bj.decisiones)||[];if(!cuerpo0)return;
        cuerpo0.innerHTML=ds.length?'<div class="usrs-tbl"><table class="cat-t"><thead><tr><th>Cuándo</th><th>Hallazgo</th><th>Cambio de estado</th><th>Quién</th><th>Justificación</th></tr></thead><tbody>'+
          ds.map(function(x,i){return '<tr class="tran-row" data-d="'+i+'" tabindex="0" role="button"><td>'+esc(cuando(x.decidido_en))+'</td><td class="mono" data-estilo="font-size:12px">'+esc(String(x.hallazgo_id||"").slice(0,8))+'</td><td>'+estPill(x.estado_anterior)+' → '+estPill(x.estado_nuevo)+(x.vence_en?'<span class="cat-sub">vence '+esc(repFecha(x.vence_en))+'</span>':'')+'</td><td>'+esc(x.decidido_por||"—")+'</td><td class="wrap">'+esc(x.justificacion||"")+'</td></tr>'}).join("")+
          '</tbody></table></div>':'<p class="empty">Todavía no hay decisiones registradas.</p>';
        cuerpo0.querySelectorAll("[data-d]").forEach(function(row){var x=ds[+row.dataset.d],it=items.filter(function(z){return String(z.id)===String(x.hallazgo_id)})[0]||{id:x.hallazgo_id,cve:"",activo_codigo:"",estado:x.estado_nuevo};
          function abrir(){abrirAsesoria({id:it.id,cve:it.cve,activo_codigo:it.activo_codigo,prioridad_final:it.prioridad_oficial,estado:it.estado},row)}
          row.addEventListener("click",abrir);row.addEventListener("keydown",function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();abrir()}})});
        return}
      var lista=catFiltrar(items.filter(function(it){return VV[vista][2](it,yo)}),f);
      if(f.orden==="mo")lista=lista.slice().sort(function(a,b){var x=a.motor&&a.motor.prioridad||9,y=b.motor&&b.motor.prioridad||9;return x-y});
      var cuerpo=$("#cat-cuerpo");if(!cuerpo)return;
      var cnt='<p class="cat-cnt"><b>'+lista.length+'</b> hallazgo'+(lista.length===1?'':'s')+' en «'+VV[vista][1]+'» · '+items.length+' abiertos en total · '+catUnicos(lista,"cve")+' CVE únicas · '+catUnicos(lista,"activo_codigo")+' activos'+(f.orden==="mo"?' · <b>ordenado por motor en sombra</b>':' · orden: prioridad oficial')+'</p>';
      if(!lista.length){cuerpo.innerHTML=cnt+'<p class="empty">Ningún hallazgo cumple estos filtros.</p>';return}
      cuerpo.innerHTML=cnt+'<div class="usrs-tbl"><table class="cat-t"><thead><tr><th>CVE</th><th>Activo</th><th>Oficial</th><th>Motor <span class="cat-sub">sombra</span></th><th>Cambio</th><th>KEV</th><th class="num">EPSS</th><th class="num">CVSS</th><th>Aplicabilidad</th><th>Asesoría <span class="cat-sub">guard</span></th><th>Revisión</th><th>Dueño</th><th class="num">Antigüedad</th><th>Estado</th></tr></thead><tbody>'+
        lista.map(function(it,i){
          var ag=it.agente,mo=it.motor,ap=catEvEstado(it,"aplicabilidad"),dd=it.detectado_en?Math.max(0,Math.floor((Date.now()-new Date(it.detectado_en))/864e5)):null;
          return '<tr class="tran-row" data-i="'+i+'" tabindex="0" role="button" title="Abrir asesoría y 4 etapas">'+
            '<td class="mono" data-estilo="font-size:12.5px">'+esc(it.cve)+'</td>'+
            '<td class="wrap">'+esc(it.activo||it.activo_codigo||"—")+'<span class="cat-sub">'+esc([it.activo_codigo,it.ambiente,it.criticidad?"criticidad "+it.criticidad:""].filter(Boolean).join(" · "))+(it.expuesto_internet?' · Internet (inventario)':'')+'</span></td>'+
            '<td>'+prioTxt(it.prioridad_oficial)+(it.no_aplica?' <span class="chip">no aplica</span>':'')+'</td>'+
            '<td>'+(mo?prioTxt(mo.prioridad)+(mo.tipo?'<span class="cat-sub">'+esc(mo.tipo)+'</span>':''):'<span class="cat-sub">sin evaluación</span>')+'</td>'+
            '<td>'+(it.cambio?'<span class="cat-cambio '+it.cambio+'">'+CAT_CAMBIO[it.cambio]+'</span>':'<span class="cat-sub">no comparable</span>')+'</td>'+
            '<td>'+(it.en_kev?'<span class="chip">KEV</span>':'<span class="cat-sub">no</span>')+'</td>'+
            '<td class="num">'+(it.epss==null?"—":(Number(it.epss)*100).toFixed(1).replace(".",",")+" %")+'</td>'+
            '<td class="num">'+(it.cvss==null?"—":Number(it.cvss).toFixed(1).replace(".",","))+'</td>'+
            '<td>'+(ap==="sin"?'<span class="cat-sub">sin evaluación</span>':esc(CAT_AP[ap]||ap))+'</td>'+
            '<td>'+(ag?esc(CAT_REC[ag.recomendacion]||"—")+'<span class="cat-sub">'+(ag.condicion?'condicionada':'aceptada')+'</span>':'<span class="cat-sub">sin asesoría</span>')+'</td>'+
            '<td>'+(ag&&ag.revision_requerida?'<span class="pill st-warn">Requerida</span>':'<span class="cat-sub">—</span>')+'</td>'+
            '<td>'+(it.dueno?esc(it.dueno):'<span class="cat-sub">sin asignar</span>')+'</td>'+
            '<td class="num">'+(dd==null?"—":dd+" d")+'</td>'+
            '<td>'+estPill(it.estado)+'</td></tr>'}).join("")+
        '</tbody></table></div><p data-estilo="font-size:12px;color:var(--muted);margin-top:6px">EPSS es la probabilidad de explotación en 30 días a nivel CVE (FIRST), no la probabilidad de compromiso del activo. El dueño del activo registra su decisión sobre el estado en la ficha (pestaña «Decidir»); la aprobación de la <b>prioridad</b> aún no existe como flujo.</p>';
      var filasNav=lista.map(function(it){return {id:it.id,cve:it.cve,activo_codigo:it.activo_codigo,prioridad_final:it.prioridad_oficial,estado:it.estado}});
      cuerpo.querySelectorAll(".tran-row").forEach(function(row){var i=+row.dataset.i;
        function abrir(){abrirAsesoria(filasNav[i],row,{lista:filasNav,i:i,filas:cuerpo.querySelectorAll(".tran-row")})}
        row.addEventListener("click",abrir);row.addEventListener("keydown",function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();abrir()}});
      });
    }
    function aplicar(){f.vista=vista;history.replaceState(null,"",catEnlace(f));RUTA_Q=(catEnlace(f).split("?")[1]||"");pintar()}
    main.querySelectorAll("[data-f]").forEach(function(c){c.addEventListener("change",function(){if(c.value)f[c.dataset.f]=c.value;else delete f[c.dataset.f];aplicar()})});
    var q=$("#cat-q"),tq=null;if(q)q.addEventListener("input",function(){clearTimeout(tq);tq=setTimeout(function(){if(q.value.trim())f.q=q.value.trim();else delete f.q;aplicar()},200)});
    pintar();
  },function(e){main.innerHTML=tit+'<p class="empty">'+esc(e.message)+'<br><button class="btn sm" data-estilo="margin-top:10px" id="rc">Reintentar</button></p>';var rc=document.getElementById("rc");if(rc)rc.addEventListener("click",viewHallazgos)});
}

/* ---------- tratamiento: M (flujo por estado), N (responsables), O (antigüedad y SLA), P (agrupación por componente)
   Estados reales de hallazgos_estado/decisiones (RDS). El panel NO cambia estados: solo lee. */
var EST_ORDEN=["pendiente_aprobacion_dueno","confirmado","en_remediacion","remediado","falso_positivo","riesgo_aceptado"];
function diasDesde(iso){var t=new Date(iso).getTime();return isNaN(t)?null:Math.max(0,Math.floor((Date.now()-t)/864e5))}
function diasHasta(f){if(!f)return null;var t=new Date(String(f).slice(0,10)+"T00:00:00").getTime(),h=new Date();h.setHours(0,0,0,0);return Math.round((t-h.getTime())/864e5)}
function viewTratamiento(){
  var tit='<div class="top"><div><h1>Seguimiento</h1><p>Flujo de estado, responsables, plazos y agrupación de trabajo. Para decidir sobre un hallazgo, ábrelo en «Revisar».</p></div>'+(DEMO?'<div class="acts"><span class="chip">Datos de ejemplo</span></div>':'')+'</div>';
  main.innerHTML=tit+'<p class="empty">Cargando…</p>';
  Promise.all([api("catalogo"),api("bandeja").catch(function(e){return {error:e.message}})]).then(function(r){
    var d=r[0],bj=r[1],it=d.items||[],T=it.length,h="";
    function sec(t,sub,cuerpo){return '<section class="card w" data-estilo="margin-bottom:16px"><div class="wh"><div><h2>'+t+'</h2><span class="src">'+sub+'</span></div></div><div class="wbody">'+cuerpo+'</div></section>'}
    function ir(f){return esc(catEnlace(f))}
    /* M: tablero por estado (reales) */
    var pe=(bj&&bj.por_estado)||{};
    var cols=EST_ORDEN.map(function(e){var abiertos=it.filter(function(x){return x.estado===e});
      var n=abiertos.length||(pe[e]||0);
      return '<div class="trat-col"><h3>'+estPill(e)+' <b>'+n+'</b></h3>'+(abiertos.length?abiertos.slice(0,6).map(function(x){return '<a class="trat-card" href="'+ir({q:x.cve,est:e})+'"><span class="mono">'+esc(x.cve)+'</span>'+prioTxt(x.prioridad_oficial)+'<span class="cat-sub">'+esc(x.activo_codigo||"")+' · '+(x.dueno?esc(x.dueno):"sin asignar")+' · '+(diasDesde(x.detectado_en)==null?"—":diasDesde(x.detectado_en)+" d")+'</span></a>'}).join("")+(abiertos.length>6?'<a class="btn sm" href="'+ir({est:e})+'">Ver '+abiertos.length+'</a>':''):(pe[e]?'<a class="cat-sub" href="#revisar?vista=decididos">cerrados: ver decisiones recientes</a>':'<p class="cat-sub">—</p>'))+'</div>'}).join("");
    h+=sec("Flujo por estado","RDS · estados_hallazgo · "+T+" abiertos",'<div class="trat-cols">'+cols+'</div><p data-estilo="font-size:12px;color:var(--muted);margin:8px 0 0">Estados reales del hallazgo. Los cambios los hace el dueño por el procedimiento autorizado (quedan en la bitácora de decisiones); el panel no ofrece botones para moverlos. La aprobación de la <b>prioridad</b> por el dueño no existe todavía como flujo.</p>');
    /* N: responsables x carga */
    var CATS=[["P1",function(x){return x.prioridad_oficial===1},{of:"1"}],["P2",function(x){return x.prioridad_oficial===2},{of:"2"}],["P3",function(x){return x.prioridad_oficial===3},{of:"3"}],["P4",function(x){return x.prioridad_oficial===4},{of:"4"}],
      ["Sin prioridad",function(x){return x.prioridad_oficial==null},{of:"sin"}],["KEV",function(x){return !!x.en_kev},{kev:"1"}],["Revisión requerida",function(x){return !!(x.agente&&x.agente.revision_requerida)},{rev:"1"}],["Plazo vencido",function(x){var dd=diasHasta(x.fecha_limite);return dd!=null&&dd<0},null]];
    var due={};it.forEach(function(x){var k=x.dueno||"";(due[k]=due[k]||[]).push(x)});
    var nombres=Object.keys(due).sort(function(a,b){return a===""?1:b===""?-1:due[b].length-due[a].length});
    if(!due[""])nombres.push("");
    h+=sec("Responsables y carga pendiente","activos.dueno_id · unidad: hallazgo",'<div class="usrs-tbl"><table class="tran-t"><thead><tr><th data-estilo="text-align:left">Dueño del activo</th>'+CATS.map(function(c){return '<th>'+c[0]+'</th>'}).join("")+'<th class="tran-tot">Σ</th></tr></thead><tbody>'+
      nombres.map(function(nm){var xs=due[nm]||[];return '<tr><td data-estilo="text-align:left;font-weight:500">'+(nm?esc(nm):'<i>Sin responsable</i>')+'</td>'+CATS.map(function(c){var n=xs.filter(c[1]).length,f=c[2]?Object.assign({dueno:nm||"sin"},c[2]):null;
        return '<td class="tran-cel '+(n?(f?"tran-click":""):"tran-cero")+'"'+(n&&f?' data-go="'+ir(f)+'" role="button" tabindex="0"':'')+'>'+(n||'·')+'</td>'}).join("")+'<td class="tran-tot">'+xs.length+'</td></tr>'}).join("")+
      '</tbody></table></div><p data-estilo="font-size:12px;color:var(--muted);margin:8px 0 0">Una fila por dueño del activo (un solo dueño por activo, sin doble conteo). Las columnas se solapan (un hallazgo puede ser P1 y KEV). No es un ranking de desempeño: la carga depende de cuántos activos y qué exposición tiene cada quien.</p>');
    /* O: antigüedad y plazos */
    var BK=[["0–7 d",0,7],["8–30 d",8,30],["31–90 d",31,90],["> 90 d",91,1e9]],SL={vencido:0,pronto:0,plazo:0,sin:0};
    var bk=BK.map(function(b){return {b:b,c:{1:0,2:0,3:0,4:0,sin:0},n:0}});
    it.forEach(function(x){var dd=diasDesde(x.detectado_en),p=x.prioridad_oficial;bk.forEach(function(r){if(dd!=null&&dd>=r.b[1]&&dd<=r.b[2]){r.c[p>=1&&p<=4?p:"sin"]++;r.n++}});
      var dh=diasHasta(x.fecha_limite);if(dh==null)SL.sin++;else if(dh<0)SL.vencido++;else if(dh<=7)SL.pronto++;else SL.plazo++});
    var mxb=Math.max(1,Math.max.apply(0,bk.map(function(r){return r.n})));
    var trans=(bj&&bj.decisiones)||[];
    h+=sec("Antigüedad, plazos y cuellos de botella","hallazgos.detectado_en · politicas_sla · decisiones",
      bk.map(function(r){return '<div class="hbar"><span>'+r.b[0]+'</span><div class="track">'+[1,2,3,4,"sin"].filter(function(p){return r.c[p]}).map(function(p){return '<div data-tip="<b>'+r.b[0]+' · '+(p==="sin"?"sin prioridad":"P"+p)+'</b>'+r.c[p]+' hallazgos" data-estilo="flex:'+r.c[p]+';background:'+(p==="sin"?"var(--line2)":PRIO[p][2])+'"></div>'}).join("")+(r.n?'':'')+'<div data-estilo="flex:'+(mxb-r.n)+'"></div></div><span class="v">'+r.n+'</span></div>'}).join("")+
      '<div class="tran-ks" data-estilo="margin-top:12px">'+catK(SL.vencido,"Plazo vencido","fecha límite SLA/KEV ya pasó",null)+catK(SL.pronto,"Vence en ≤ 7 días","",null)+catK(SL.plazo,"En plazo","",null)+catK(SL.sin,"Sin plazo","sin fecha límite calculada (SLA o KEV)",null)+'</div>'+
      '<p data-estilo="font-size:12px;color:var(--muted);margin:10px 0 0">Antigüedad = días desde que se detectó (hallazgos abiertos; los cerrados no entran, así que no es un tiempo de ciclo). '+
      (trans.length?'Tiempos entre etapas: '+trans.length+' transiciones registradas en la bitácora reciente; se requieren más para estimar tiempos por etapa con rigor.':'<b>Tiempos entre etapas: no calculables</b> — no hay transiciones de estado registradas todavía (detección → confirmación → remediación).')+'</p>');
    /* P: agrupación por componente */
    var cp={};it.forEach(function(x){if(!x.producto)return;var k=catComp(x);(cp[k]=cp[k]||[]).push(x)});
    var camp=Object.keys(cp).map(function(k){var xs=cp[k];return {k:k,xs:xs,cves:xs.map(function(x){return x.cve}).filter(function(v,i,a){return a.indexOf(v)===i}),act:xs.map(function(x){return x.activo_codigo}).filter(function(v,i,a){return a.indexOf(v)===i}),
      p:Math.min.apply(0,xs.map(function(x){return x.prioridad_oficial||9})),kev:xs.some(function(x){return x.en_kev})}}).filter(function(c){return c.xs.length>1}).sort(function(a,b){return a.p-b.p||b.xs.length-a.xs.length});
    h+=sec("Agrupación por componente (campañas candidatas)","componentes · producto y versión exactos",
      camp.length?'<div class="cat-ks">'+camp.map(function(c){return '<a class="cat-k" href="'+ir({comp:c.k})+'"><span class="l mono">'+esc(c.k)+'</span><span class="n">'+c.xs.length+'</span><span class="d">hallazgos · '+c.cves.length+' CVE · '+c.act.length+' activo'+(c.act.length===1?'':'s')+(c.kev?' · KEV':'')+'</span><span class="d">'+(c.p<9?prioTxt(c.p)+' más urgente (oficial)':'sin prioridad')+'</span></a>'}).join("")+'</div>':
        '<p class="empty">Ningún componente (producto + versión) concentra más de un hallazgo abierto.</p>',
      '');
    main.innerHTML=tit+catCtx(d.meta)+h+
      '<p data-estilo="font-size:12px;color:var(--muted)">Las agrupaciones solo juntan hallazgos con el mismo producto y versión exactos: son oportunidades de coordinación, no autorizaciones para ejecutar. Una misma CVE no implica una sola solución.</p>';
    main.querySelectorAll("[data-go]").forEach(function(x){function g(){location.hash=x.dataset.go}x.addEventListener("click",g);x.addEventListener("keydown",function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();g()}})});
  },function(e){main.innerHTML=tit+'<p class="empty">'+esc(e.message)+'<br><button class="btn sm" data-estilo="margin-top:10px" id="rtr">Reintentar</button></p>';var x=document.getElementById("rtr");if(x)x.addEventListener("click",viewTratamiento)});
}

/* ---------- alta de activos desde el panel (solo admin) ---------- */
var TIPO_ACT={servicio:"Servicio",base_datos:"Base de datos",servidor:"Servidor",contenedor:"Contenedor",funcion_serverless:"Función serverless",aplicacion_movil:"App móvil",red:"Red",saas:"SaaS",otro:"Otro"};
var CAPA_ACT={presentacion:"Presentación",aplicacion:"Aplicación",datos:"Datos",infraestructura:"Infraestructura",red:"Red"};
var CLASIF_ACT={publica:"Pública",interna:"Interna",confidencial:"Confidencial",restringida:"Restringida"};
var CRIT_ACT={1:"1 · muy baja",2:"2 · baja",3:"3 · media",4:"4 · alta",5:"5 · crítica"};
var TIPO_SUG={dynamodb:"base_datos",rds:"base_datos",elasticache:"base_datos",ec2:"servidor",lambda:"funcion_serverless",s3:"otro",eks:"contenedor",ecs:"contenedor"};
function slugCod(s){return String(s||"").toLowerCase().replace(/[^a-z0-9._-]+/g,"-").replace(/^[._-]+|[._-]+$/g,"").slice(0,63)}
function altaCerrar(){var d=document.getElementById("dlg-alta");if(d)d.remove();document.removeEventListener("keydown",altaTecla)}
function altaTecla(e){if(e.key==="Escape")altaCerrar()}
function opt(v,txt,sel){return '<option value="'+esc(v)+'"'+(sel?' selected':'')+'>'+esc(txt)+'</option>'}
function abrirAltaActivo(rec){
  if(!esAdmin()){toast("Solo un administrador puede dar de alta activos.");return}
  altaCerrar();
  var f=document.createElement("div");f.id="dlg-alta";f.className="dlg-fondo";
  f.innerHTML='<div class="dlg-card" role="dialog" aria-modal="true" aria-label="Alta de activo"><p class="empty">Cargando opciones…</p></div>';
  document.body.appendChild(f);document.addEventListener("keydown",altaTecla);
  f.addEventListener("click",function(e){if(e.target===f)altaCerrar()});
  api("inventario-opciones").then(function(o){
    var card=f.querySelector(".dlg-card");if(!card)return;
    var cod=slugCod(rec&&(rec.etiqueta_activo||rec.nombre)),tipoSug=rec&&TIPO_SUG[rec.tipo]||"servicio";
    card.innerHTML='<h3>Alta de activo en el inventario</h3>'+
      '<p class="dlg-sub">'+(rec?'Desde el recurso <b>'+esc(rec.nombre)+'</b>'+(rec.region?' ('+esc(rec.region)+')':'')+'. ':'')+'La prioridad/estado no se tocan: solo se registra el activo.</p>'+
      '<form autocomplete="off"><div class="dlg-grid">'+
        '<div class="dlg-field"><label>Código *</label><input id="a-cod" value="'+esc(cod)+'" pattern="[a-z0-9][a-z0-9._-]{1,62}" required></div>'+
        '<div class="dlg-field"><label>Nombre *</label><input id="a-nom" value="'+esc(rec&&rec.nombre||"")+'" required></div>'+
        '<div class="dlg-field"><label>Tipo *</label><select id="a-tipo">'+Object.keys(TIPO_ACT).map(function(k){return opt(k,TIPO_ACT[k],k===tipoSug)}).join("")+'</select></div>'+
        '<div class="dlg-field"><label>Capa</label><select id="a-capa">'+opt("","—",true)+Object.keys(CAPA_ACT).map(function(k){return opt(k,CAPA_ACT[k])}).join("")+'</select></div>'+
        '<div class="dlg-field"><label>Dominio de negocio *</label><input id="a-dom" list="a-doms" required><datalist id="a-doms">'+(o.dominios||[]).map(function(x){return opt(x,x)}).join("")+'</datalist></div>'+
        '<div class="dlg-field"><label>Criticidad *</label><select id="a-crit">'+[1,2,3,4,5].map(function(n){return opt(n,CRIT_ACT[n],n===3)}).join("")+'</select></div>'+
        '<div class="dlg-field"><label>Clasificación *</label><select id="a-clasif">'+Object.keys(CLASIF_ACT).map(function(k){return opt(k,CLASIF_ACT[k],k==="interna")}).join("")+'</select></div>'+
        '<div class="dlg-field"><label>Dueño *</label><select id="a-dueno"><option value="">Elige…</option>'+(o.usuarios||[]).map(function(u){return opt(u.id,u.nombre+" ("+u.correo+")")}).join("")+'</select></div>'+
        '<div class="dlg-field col2"><label>Equipo</label><select id="a-equipo">'+opt("","—",true)+(o.equipos||[]).map(function(eq){return opt(eq.id,eq.nombre)}).join("")+'</select></div>'+
        '<div class="dlg-field col2"><label>Descripción</label><textarea id="a-desc" rows="2"></textarea></div>'+
      '</div><p id="a-err" class="dlg-err" data-estilo="display:none"></p>'+
      '<div class="dlg-foot"><button type="button" class="btn" id="a-cancel">Cancelar</button><button type="submit" class="btn pri" id="a-ok">Dar de alta</button></div></form>';
    card.querySelector("#a-cancel").addEventListener("click",altaCerrar);
    card.querySelector("form").addEventListener("submit",function(e){
      e.preventDefault();
      var err=card.querySelector("#a-err"),bt=card.querySelector("#a-ok");
      function val(id){return (card.querySelector(id).value||"").trim()}
      var body={codigo:val("#a-cod"),nombre:val("#a-nom"),tipo:val("#a-tipo"),capa:val("#a-capa")||null,
        dominio_negocio:val("#a-dom"),criticidad:+val("#a-crit"),clasificacion_informacion:val("#a-clasif"),
        dueno_id:val("#a-dueno"),equipo_id:val("#a-equipo")||null,descripcion:val("#a-desc")||null};
      if(!body.dueno_id){err.textContent="Elige un dueño.";err.style.display="";return}
      bt.disabled=true;err.style.display="none";
      api("activos",{method:"POST",body:body}).then(function(res){
        altaCerrar();
        toast("Activo «"+res.codigo+"» creado. Etiqueta el recurso en AWS con activo="+res.codigo+" para que la CMDB lo marque como registrado.");
        cache={};viewPanel(true);
      },function(er){bt.disabled=false;err.textContent=er.message||"No se pudo dar de alta el activo.";err.style.display=""});
    });
    card.querySelector("#a-cod").focus();
  },function(e){var card=f.querySelector(".dlg-card");if(card)card.innerHTML='<p class="empty">'+esc(e.message||"No se pudieron cargar las opciones.")+'<br><button class="btn sm" data-estilo="margin-top:10px" id="a-x">Cerrar</button></p>';var x=document.getElementById("a-x");if(x)x.addEventListener("click",altaCerrar)});
}

/* ---------- estado ---------- */
var FREQS=[["1h","Cada hora"],["6h","Cada 6 horas"],["12h","Cada 12 horas"],["24h","Una vez al día"],["7d","Una vez por semana"]];
var FEED_META={
  nvd:{nombre:"NVD + KEV",desc:"Vulnerabilidades nuevas y el catálogo de explotación conocida de CISA"},
  epss:{nombre:"EPSS",desc:"Probabilidad de explotación de FIRST"},
  osv:{nombre:"GitHub Advisories (OSV)",desc:"Avisos revisados de paquetes de código abierto"}
};
var WIDGETS={
  a_ctx:{t:"Centro de operaciones: qué hay y qué investigar",src:"RDS oficial ⨝ motor sombra ⨝ asesoría · por hallazgo",spans:[12],span:12,need:["catalogo"]},
  k_crit:{t:"Críticas abiertas",src:"hallazgos · prioridad",spans:[2,3,4],span:2,kpi:1,need:["resumen"],go:{of:"1",na:"0"}},
  k_kev:{t:"En KEV y en tus activos",src:"hallazgos · kev",spans:[2,3,4],span:2,kpi:1,need:["resumen"],go:{kev:"1",na:"0"}},
  k_epss:{t:"EPSS 0,5 o más",src:"vulnerabilidad_epss",spans:[2,3,4],span:2,kpi:1,need:["resumen"]},
  k_exp:{t:"Activos expuestos",src:"activos · exposición",spans:[2,3,4],span:2,kpi:1,need:["resumen"]},
  k_sin:{t:"Sin registrar",src:"recursos_descubiertos",spans:[2,3,4],span:2,kpi:1,need:["resumen"]},
  k_sla:{t:"SLA por vencer",src:"politicas_sla",spans:[2,3,4],span:2,kpi:1,need:["resumen"]},
  top:{t:"Hallazgos abiertos por prioridad",src:"hallazgos ⨝ activos ⨝ vulnerabilidades",spans:[8,12],span:8,need:["hallazgos"]},
  tendencia:{t:"Tendencia de hallazgos",src:"metricas_diarias",spans:[6,8,12],span:8,need:["tendencia"]},
  prioridad:{t:"Distribución actual",src:"hallazgos · prioridad",spans:[4,6,12],span:4,need:["resumen"]},
  b_dist:{t:"Prioridad oficial vs. motor (sombra)",src:"RDS oficial · S3 motor sombra",spans:[6,8,12],span:6,need:["catalogo"]},
  q_evid:{t:"Evidencia que recibió el motor",src:"S3 motor · advertencias por dimensión",spans:[6,8,12],span:6,need:["catalogo"]},
  d_pxi:{t:"Probabilidad × impacto (valoraciones válidas)",src:"asesoría · propuesta P/I · aplicabilidad",spans:[4,6,12],span:6,need:["catalogo"]},
  k_acc:{t:"Acciones sugeridas por el agente",src:"asesoría aceptada por guard · plan y controles",spans:[4,6,12],span:6,need:["catalogo"]},
  g_act:{t:"Concentración por activo",src:"hallazgos ⨝ activos · por prioridad",spans:[6,8,12],span:12,need:["catalogo"]},
  q_calidad:{t:"Calidad de las asesorías según las personas",src:"retroalimentacion_asesoria · calificaciones",spans:[4,6,12],span:6,need:["retroalimentacion-resumen"]},
  r_hist:{t:"Evolución por cohorte de detección",src:"hallazgos · evaluaciones · decisiones · metricas_diarias",spans:[6,8,12],span:6,need:["historial"]},
  s_salud:{t:"Salud e integridad del flujo",src:"Step Functions · salida de cada ejecución",spans:[6,8,12],span:12,need:["sistema/salud"]},
  feeds:{t:"Estado de las fuentes",src:"configuración · flujo",spans:[4,6,12],span:4,need:["sistema/configuracion","sistema/ejecuciones"]},
  sinreg:{t:"Recursos sin registrar",src:"recursos_descubiertos",spans:[4,6,12],span:6,need:["recursos"]},
  corridas:{t:"Últimas ejecuciones del flujo",src:"Step Functions",spans:[4,6,12],span:6,need:["sistema/ejecuciones"]},
  cmdbcob:{t:"Cobertura del CMDB por tipo",src:"recursos_descubiertos",spans:[4,6,12],span:4,off:1,need:["cobertura"]},
  ambiguos:{t:"Casos ambiguos para revisión",src:"evaluaciones · ambiguo",spans:[4,6,12],span:4,off:1,need:["ambiguos"]},
  porcrit:{t:"Hallazgos por criticidad del activo",src:"hallazgos ⨝ activos",spans:[4,6,12],span:4,off:1,need:["por-criticidad"]}
};
var ORDER=Object.keys(WIDGETS);
function defLayout(){return ORDER.map(function(id){return {id:id,span:WIDGETS[id].span,on:!WIDGETS[id].off}})}
var S=(function(){
  var s=lsGet(KEY)||{};
  var lay=(s.layout||[]).filter(function(x){return WIDGETS[x.id]});
  ORDER.forEach(function(id){if(!lay.some(function(x){return x.id===id}))lay.push({id:id,span:WIDGETS[id].span,on:!WIDGETS[id].off})});
  lay.forEach(function(x){if(WIDGETS[x.id].spans.indexOf(x.span)<0)x.span=WIDGETS[x.id].span});
  return {layout:lay,rango:s.rango||30,tema:s.tema||"auto"};
})();
function save(){lsSet(KEY,S)}
function applyTheme(){var r=document.documentElement;if(S.tema==="auto")r.removeAttribute("data-theme");else r.setAttribute("data-theme",S.tema)}
applyTheme();
var editando=false,dragId=null,cache={},DATA={},ro=new ResizeObserver(function(es){es.forEach(function(e){if(e.target._redraw)e.target._redraw()})});

/* ---------- carga de datos ---------- */
function pedir(clave){
  var ruta=clave==="tendencia"?"tendencia?dias="+S.rango:clave==="hallazgos"?"hallazgos?limite=8":clave;
  var c=cache[ruta];if(c&&Date.now()-c.t<30000)return Promise.resolve(c.v);
  return api(ruta).then(function(v){cache[ruta]={t:Date.now(),v:v};return v});
}
function cargar(){
  var need={"sistema/ejecuciones":1};
  S.layout.forEach(function(x){if(x.on)WIDGETS[x.id].need.forEach(function(k){need[k]=1})});
  DATA={};
  return Promise.all(Object.keys(need).map(function(k){
    return pedir(k).then(function(v){DATA[k]={ok:true,v:v}},function(e){DATA[k]={ok:false,e:e.message}});
  }));
}

/* ---------- tooltip y avisos ---------- */
var tip=$("#tip");
/* El tooltip se arma con nodos de texto: solo el titulo inicial <b>..</b> y los saltos <br> se respetan; nada se interpreta como HTML. */
function pintarTip(raw){tip.textContent="";var m=/^<b>([\s\S]*?)<\/b>([\s\S]*)$/.exec(String(raw||""));if(!m){tip.textContent=raw||"";return}var b=document.createElement("b");b.textContent=m[1];tip.appendChild(b);m[2].split("<br>").forEach(function(l,i){if(i)tip.appendChild(document.createElement("br"));tip.appendChild(document.createTextNode(l))})}
function showTip(raw,x,y){pintarTip(raw);tip.classList.add("on");var w=tip.offsetWidth,h=tip.offsetHeight;
  var nx=Math.min(Math.max(8,x+14),innerWidth-w-8),ny=y-h-12<8?y+16:y-h-12;tip.style.left=nx+"px";tip.style.top=ny+"px"}
function hideTip(){tip.classList.remove("on")}
document.addEventListener("pointerover",function(e){var t=e.target.closest&&e.target.closest("[data-tip]");if(t)showTip(t.getAttribute("data-tip"),e.clientX,e.clientY)});
document.addEventListener("pointermove",function(e){var t=e.target.closest&&e.target.closest("[data-tip]");if(t)showTip(t.getAttribute("data-tip"),e.clientX,e.clientY);else if(!e.target.closest(".chart.hov"))hideTip()});
var toastT;function toast(m){var t=$("#toast");t.textContent=m;t.classList.add("on");clearTimeout(toastT);toastT=setTimeout(function(){t.classList.remove("on")},4200)}

/* ---------- graficas ---------- */
function spark(vals){
  if(!vals||vals.length<2)return "";
  var w=84,h=26,mn=Math.min.apply(0,vals),mx=Math.max.apply(0,vals),p=3;
  var pts=vals.map(function(v,i){return [p+i*(w-2*p)/(vals.length-1),h-p-(v-mn)/(mx-mn||1)*(h-2*p)]});
  var l=pts[pts.length-1];
  return '<svg class="spark" viewBox="0 0 '+w+' '+h+'" aria-hidden="true"><polyline fill="none" stroke="var(--accent)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" points="'+pts.map(function(p){return p[0].toFixed(1)+","+p[1].toFixed(1)}).join(" ")+'"/><circle cx="'+l[0]+'" cy="'+l[1]+'" r="3.2" fill="var(--accent)" stroke="var(--panel)" stroke-width="2"/></svg>';
}
function niceMax(v){if(v<=0)return 5;var p=Math.pow(10,Math.floor(Math.log10(v))),f=v/p;return (f<=1?1:f<=2?2:f<=5?5:10)*p}
function drawLines(host,series,labels){
  var n=labels.length,W=Math.max(280,host.clientWidth),H=Math.min(250,Math.max(190,W*.38)),L=34,R=12,T=10,B=24;
  var mx=niceMax(Math.max.apply(0,series.map(function(s){return Math.max.apply(0,s.v)}))*1.05);
  function X(i){return L+i*(W-L-R)/(n-1)}function Y(v){return T+(1-v/mx)*(H-T-B)}
  var s='<svg viewBox="0 0 '+W+' '+H+'" role="img" aria-label="Hallazgos abiertos por prioridad, '+n+' días">';
  for(var g=0;g<=4;g++){var gv=mx*g/4,gy=Y(gv);s+='<line class="gl" x1="'+L+'" x2="'+(W-R)+'" y1="'+gy+'" y2="'+gy+'"/><g class="axis"><text x="'+(L-8)+'" y="'+(gy+4)+'" text-anchor="end">'+Math.round(gv)+'</text></g>'}
  var ticks=Math.min(n,W<420?3:5);
  for(var k=0;k<ticks;k++){var ix=Math.round(k*(n-1)/(ticks-1));s+='<g class="axis"><text x="'+X(ix)+'" y="'+(H-6)+'" text-anchor="'+(k===0?"start":k===ticks-1?"end":"middle")+'">'+corta(labels[ix])+'</text></g>'}
  series.forEach(function(se){
    s+='<polyline fill="none" stroke="'+se.c+'" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" points="'+se.v.map(function(v,i){return X(i).toFixed(1)+","+Y(v).toFixed(1)}).join(" ")+'"/>';
    s+='<circle cx="'+X(n-1)+'" cy="'+Y(se.v[n-1])+'" r="4" fill="'+se.c+'" stroke="var(--panel)" stroke-width="2"/>';
  });
  s+='<line id="xh" y1="'+T+'" y2="'+(H-B)+'" stroke="var(--muted)" stroke-width="1" stroke-dasharray="3 3" data-estilo="display:none"/>';
  series.forEach(function(se,i){s+='<circle id="hc'+i+'" r="4.5" fill="'+se.c+'" stroke="var(--panel)" stroke-width="2" data-estilo="display:none"/>'});
  s+='<rect x="'+L+'" y="'+T+'" width="'+(W-L-R)+'" height="'+(H-T-B)+'" fill="transparent" id="hit"/></svg>';
  host.innerHTML=s;host.classList.add("hov");
  var svg=host.querySelector("svg"),hit=svg.querySelector("#hit"),xh=svg.querySelector("#xh");
  function mv(e){
    var r=svg.getBoundingClientRect(),px=(e.clientX-r.left)*W/r.width,i=Math.round((px-L)/(W-L-R)*(n-1));i=Math.max(0,Math.min(n-1,i));
    xh.setAttribute("x1",X(i));xh.setAttribute("x2",X(i));xh.style.display="";
    series.forEach(function(se,j){var c=svg.querySelector("#hc"+j);c.setAttribute("cx",X(i));c.setAttribute("cy",Y(se.v[i]));c.style.display=""});
    showTip("<b>"+corta(labels[i])+"</b>"+series.map(function(se){return se.n+": "+se.v[i]}).join("<br>"),e.clientX,e.clientY);
  }
  hit.addEventListener("pointermove",mv);
  hit.addEventListener("pointerleave",function(){xh.style.display="none";svg.querySelectorAll("circle[id^=hc]").forEach(function(c){c.style.display="none"});hideTip()});
}

/* ---------- widgets ---------- */
var PRIO={1:["Crítica","pr1","var(--p1)"],2:["Alta","pr2","var(--p2)"],3:["Media","pr3","var(--p3)"],4:["Baja","pr4","var(--p4)"]};
var ESTADO={pendiente_aprobacion_dueno:"Pendiente del dueño",confirmado:"Confirmado",en_remediacion:"En remediación",remediado:"Remediado",falso_positivo:"Falso positivo",riesgo_aceptado:"Riesgo aceptado"};
var TIPO={lambda:"Lambda",ec2:"EC2",rds:"RDS",s3:"S3",dynamodb:"DynamoDB",eks:"EKS",ecs:"ECS",elasticache:"ElastiCache"};
var TIPO_IC={dynamodb:IC.db,rds:IC.db,ec2:IC.box,eks:IC.box,ecs:IC.box,lambda:IC.fn,s3:IC.cloud,elasticache:IC.db};
function dato(k){var d=DATA[k];return d&&d.ok?d.v:null}
function falla(b,k){var d=DATA[k];b.innerHTML='<p class="empty">'+(d&&d.e?esc(d.e):"No se pudo cargar.")+'<br><button class="btn sm" data-estilo="margin-top:10px" data-reintento>Reintentar</button></p>';
  var bt=b.querySelector("[data-reintento]");if(bt)bt.addEventListener("click",function(){cache={};viewPanel(true)})}
function vacio(b,txt){b.innerHTML='<p class="empty">'+txt+'</p>'}
function kpi(b,k,key,fmt,opts){
  var r=dato("resumen");if(!r)return falla(b,"resumen");
  var val=r.hoy[key],cam=r.cambio[key],txt,cls="flat",ic="";
  if(cam==null){txt=opts&&opts.pie||"Sin historial todavía"}
  else if(cam===0){txt="Sin cambios desde "+corta(r.comparado_con)}
  else{txt=(cam>0?"+":"−")+Math.abs(cam)+" desde "+corta(r.comparado_con);cls=cam>0?"bad":"good";ic=cam>0?IC.up:IC.down}
  var serie=(r.serie_corta||[]).map(function(p){return p[key]});
  b.innerHTML='<div class="kval">'+(fmt?fmt(val,r.hoy):val)+'</div><div class="kfoot"><span class="delta '+cls+'">'+ic+txt+'</span>'+spark(serie)+'</div>';
}
function catK(n,l,d,f){var h='<span class="n">'+n+'</span><span class="l">'+l+'</span>'+(d?'<span class="d">'+d+'</span>':'');return f?'<a class="cat-k" href="'+catEnlace(f)+'">'+h+'</a>':'<div class="cat-k">'+h+'</div>'}
var R={
  a_ctx:function(b){
    var d=dato("catalogo");if(!d)return falla(b,"catalogo");
    var it=d.items||[],m=d.meta||{},T=it.length;
    if(!T)return vacio(b,"No hay hallazgos abiertos.");
    function n(fn){return it.filter(fn).length}
    var p1o=n(function(x){return x.prioridad_oficial===1}),p1m=n(function(x){return x.motor&&x.motor.prioridad===1});
    var sube=n(function(x){return x.cambio==="sube"}),baja=n(function(x){return x.cambio==="baja"}),igual=n(function(x){return x.cambio==="igual"}),nc=n(function(x){return x.cambio==null});
    var ase=n(function(x){return !!x.agente}),cond=n(function(x){return x.agente&&x.agente.condicion}),rev=n(function(x){return x.agente&&x.agente.revision_requerida});
    var apl=n(function(x){return catEvEstado(x,"aplicabilidad")==="sin_confirmar"});
    b.innerHTML=catCtx(m)+'<div class="cat-ks">'+
      catK(T,"Hallazgos abiertos",catUnicos(it,"cve")+" CVE únicas · "+catUnicos(it,"activo_codigo")+" activos",{})+
      catK(p1o,"P1 oficial (cruce)","de "+T+" hallazgos",{of:"1"})+
      catK(p1m,"P1 motor (sombra)","de "+m.con_motor+" con evaluación del motor",{mo:"1"})+
      catK(sube,"↑ Más urgentes en el motor","que en la clasificación oficial",{cambio:"sube"})+
      catK(baja,"↓ Menos urgentes en el motor",igual+" sin cambio · "+nc+" no comparables",{cambio:"baja"})+
      catK(apl,"Aplicabilidad sin confirmar","de "+m.con_motor+" evaluados por el motor",{ap:"sin_confirmar"})+
      catK(ase,"Asesorías aceptadas por el guard",cond+" condicionadas · no vinculantes",{rec:"con"})+
      catK(rev,"Requieren revisión humana","según la asesoría",{rev:"1"})+
      catK("—","Aprobaciones del dueño","sin flujo de aprobación implementado: 0 acreditadas",null)+
      '</div><p data-estilo="font-size:12px;color:var(--muted);margin:10px 0 0">Cada tarjeta abre en la cola los hallazgos exactos que cuenta. Un cambio de clasificación no es una remediación.</p>';
  },
  b_dist:function(b){
    var d=dato("catalogo");if(!d)return falla(b,"catalogo");
    var it=d.items||[],T=it.length;if(!T)return vacio(b,"No hay hallazgos abiertos.");
    function cuenta(fn){var c={1:0,2:0,3:0,4:0,sin:0};it.forEach(function(x){var v=fn(x);c[v>=1&&v<=4?v:"sin"]++});return c}
    var co=cuenta(function(x){return x.prioridad_oficial}),cm=cuenta(function(x){return x.motor&&x.motor.prioridad});
    var mx=Math.max(1,Math.max.apply(0,[1,2,3,4,"sin"].map(function(k){return Math.max(co[k],cm[k])})));
    function barra(cls,v,etq,f){return '<button class="ab-b '+cls+'" data-estilo="height:'+Math.max(2,Math.round(v/mx*100))+'%" data-go="'+esc(catEnlace(f))+'" aria-label="'+esc(etq+": "+v)+'" data-tip="<b>'+esc(etq)+'</b>'+v+' de '+T+' hallazgos"><span>'+v+'</span></button>'}
    b.innerHTML='<div class="legend"><span><i data-estilo="background:var(--line2)"></i>Oficial (cruce)</span><span><i data-estilo="background:var(--accent)"></i>Motor (sombra, no oficial)</span></div>'+
      '<div class="ab" role="group" aria-label="Distribución por prioridad: oficial y motor">'+[1,2,3,4,"sin"].map(function(k){
        var lbl=k==="sin"?"Sin dato":"P"+k;
        return '<div class="ab-g"><div class="ab-bars">'+barra("ab-of",co[k],"Oficial "+lbl,{of:k==="sin"?"sin":String(k)})+barra("ab-mo",cm[k],"Motor "+lbl,{mo:k==="sin"?"sin":String(k)})+'</div><span class="ab-lbl">'+(k==="sin"?lbl:prioTxt(k))+'</span></div>'}).join("")+'</div>'+
      '<p data-estilo="font-size:12px;color:var(--muted);margin:4px 0 0">Denominador: '+T+' hallazgos abiertos. Oficial con prioridad: '+(T-co.sin)+'. Motor con evaluación: '+(T-cm.sin)+'. «Sin dato» se muestra aparte (no es P4). Menos P1/P2 en el motor no significa que se haya parcheado nada.</p>';
    b.querySelectorAll("[data-go]").forEach(function(x){x.addEventListener("click",function(){location.hash=x.dataset.go})});
  },
  q_evid:function(b){
    var d=dato("catalogo");if(!d)return falla(b,"catalogo");
    var it=d.items||[],T=it.length;if(!T)return vacio(b,"No hay hallazgos abiertos.");
    var orden=["sin_verificar","sin_confirmar","desconocida","sin_advertencia","confirmada","no_aplica","sin"];
    var usados={};
    var filas=CAT_DIM.map(function(x){var c={};it.forEach(function(h){var e=catEvEstado(h,x[0]);c[e]=(c[e]||0)+1;usados[e]=1});
      var segs=orden.filter(function(e){return c[e]}).map(function(e){return '<button class="ev-seg '+CAT_EV[e][1]+'" data-estilo="flex:'+c[e]+'" data-go="'+esc(catEnlace({ev:x[0]+"."+e}))+'" aria-label="'+esc(x[1]+": "+CAT_EV[e][0]+" "+c[e])+'" data-tip="<b>'+esc(x[1])+' · '+esc(CAT_EV[e][0])+'</b>'+c[e]+' de '+T+' hallazgos"></button>'}).join("");
      var pend=(c.sin_verificar||0)+(c.sin_confirmar||0);
      return '<div class="hbar"><span>'+esc(x[1])+'</span><div class="track">'+segs+'</div><span class="v">'+pend+'/'+T+'</span></div>'}).join("");
    b.innerHTML='<div class="legend">'+orden.filter(function(e){return usados[e]}).map(function(e){return '<span><i class="'+CAT_EV[e][1]+'"></i>'+CAT_EV[e][0]+'</span>'}).join("")+'</div>'+filas+
      '<p data-estilo="font-size:12px;color:var(--muted);margin:8px 0 0">Cifra a la derecha: pendientes de verificar o confirmar, sobre '+T+' hallazgos. «Sin advertencia» significa que el motor no reportó falta, no que la evidencia esté verificada. No es un índice de confianza: cada dimensión se lee por separado.</p>';
    b.querySelectorAll("[data-go]").forEach(function(x){x.addEventListener("click",function(){location.hash=x.dataset.go})});
  },
  d_pxi:function(b){
    var d=dato("catalogo");if(!d)return falla(b,"catalogo");
    var it=d.items||[],T=it.length;if(!T)return vacio(b,"No hay hallazgos abiertos.");
    var c={},val=0,cond=0,sinv=0,sine=0;
    it.forEach(function(x){var v=catVal(x);if(v==="valida"){var k=x.agente.valoracion.p+"."+x.agente.valoracion.i;c[k]=(c[k]||0)+1;val++}else if(v==="condicionada")cond++;else if(v==="sin_valoracion")sinv++;else sine++});
    var mx=Math.max(1,Math.max.apply(0,Object.keys(c).map(function(k){return c[k]}).concat([0])));
    var filas=[3,2,1].map(function(pp){return '<tr><th class="tran-rh">P '+pp+'</th>'+[1,2,3].map(function(ii){var n=c[pp+"."+ii]||0;
      return '<td class="tran-cel '+(n?"tran-click":"tran-cero")+'"'+(n?' data-go="'+esc(catEnlace({pi:pp+"."+ii}))+'" role="button" tabindex="0" data-estilo="background:color-mix(in srgb,var(--accent) '+Math.round(12+n/mx*45)+'%,var(--panel))"':'')+' title="P '+pp+' × I '+ii+' (producto '+pp*ii+'): '+n+'">'+(n||'·')+'<span class="cat-sub">'+pp*ii+'</span></td>'}).join("")+'</tr>'}).join("");
    b.innerHTML='<div class="usrs-tbl"><table class="tran-t"><thead><tr><th></th><th class="tran-cap" colspan="3">Impacto →</th></tr><tr><th class="tran-rh">Probabilidad ↓</th><th>I 1</th><th>I 2</th><th>I 3</th></tr></thead><tbody>'+filas+'</tbody></table></div>'+
      '<div class="tran-ks" data-estilo="margin-top:12px">'+
        catK(val,"Válidas (en la matriz)","aplicabilidad confirmada y sin condición",val?{val:"valida"}:null)+
        catK(cond,"Condicionadas (fuera)","el agente propuso P/I, pero la aplicabilidad no está confirmada",cond?{val:"condicionada"}:null)+
        catK(sinv+sine,"Sin valoración",sine+" sin evaluación del motor",(sinv+sine)?{val:"sin"}:null)+'</div>'+
      '<p data-estilo="font-size:12px;color:var(--muted);margin:8px 0 0">Escala ordinal 1–3. El número pequeño es P×I solo como referencia: no es una prioridad nueva ni reemplaza la del motor. Intensidad = frecuencia, no umbral de riesgo (no hay umbrales oficiales aprobados). Las propuestas condicionadas no se dibujan.</p>';
    b.querySelectorAll("[data-go]").forEach(function(x){function ir(){location.hash=x.dataset.go}x.addEventListener("click",ir);x.addEventListener("keydown",function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();ir()}})});
  },
  k_acc:function(b){
    var d=dato("catalogo");if(!d)return falla(b,"catalogo");
    var it=d.items||[];var con=it.filter(function(x){return x.agente&&x.agente.acciones});
    if(!con.length)return vacio(b,"No hay asesorías con plan de acción en la ventana del motor.");
    var filas=[];
    [["plan","Plan de acción"],["controles","Controles"]].forEach(function(g){var t={},h={};
      con.forEach(function(x){var a=x.agente.acciones[g[0]]||{};Object.keys(a).forEach(function(k){t[k]=(t[k]||0)+a[k];h[k]=(h[k]||0)+1})});
      Object.keys(t).sort(function(a,b){return t[b]-t[a]}).forEach(function(k){filas.push('<tr class="tran-row" data-go="'+esc(catEnlace({acc:g[0]+"."+k}))+'" tabindex="0" role="button"><td>'+g[1]+'</td><td><span class="chip">'+esc(ASE_TIPO[k]||k)+'</span></td><td class="num">'+t[k]+'</td><td class="num">'+h[k]+'</td><td><span class="pill st-off">Sin estado acreditado</span></td></tr>')})});
    b.innerHTML='<div class="usrs-tbl"><table><thead><tr><th>Grupo</th><th>Tipo</th><th class="num">Acciones</th><th class="num">Hallazgos</th><th>Estado de revisión</th></tr></thead><tbody>'+filas.join("")+'</tbody></table></div>'+
      '<p data-estilo="font-size:12px;color:var(--muted);margin:8px 0 0">Se cuentan <b>acciones</b> (un hallazgo puede tener varias) por su campo estructurado «tipo», solo de asesorías aceptadas por el guard. No hay flujo de revisión de acciones: ninguna figura como aprobada ni ejecutada.</p>';
    b.querySelectorAll("[data-go]").forEach(function(x){function ir(){location.hash=x.dataset.go}x.addEventListener("click",ir);x.addEventListener("keydown",function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();ir()}})});
  },
  g_act:function(b){
    var d=dato("catalogo");if(!d)return falla(b,"catalogo");
    var it=d.items||[];if(!it.length)return vacio(b,"No hay hallazgos abiertos.");
    var modo=b._modo||"oficial";
    function pr(x){return modo==="motor"?(x.motor&&x.motor.prioridad):x.prioridad_oficial}
    var g={};it.forEach(function(x){var a=x.activo_codigo||"—",r=g[a]||(g[a]={a:a,n:0,c:{1:0,2:0,3:0,4:0,sin:0},crit:x.criticidad,amb:x.ambiente});var p=pr(x);r.c[p>=1&&p<=4?p:"sin"]++;r.n++});
    var filas=Object.keys(g).map(function(k){return g[k]}).sort(function(a,b){for(var p=1;p<=4;p++){if(b.c[p]!==a.c[p])return b.c[p]-a.c[p]}return b.n-a.n});
    var mx=Math.max.apply(0,filas.map(function(r){return Math.max(r.c[1],r.c[2],r.c[3],r.c[4],r.c.sin)}));
    var top=filas.slice(0,12),k=modo==="motor"?"mo":"of";
    b.innerHTML='<div class="cat-f"><label>Prioridad<select class="sel" id="g-modo"><option value="oficial">Oficial (cruce)</option><option value="motor"'+(modo==="motor"?" selected":"")+'>Motor (sombra)</option></select></label></div>'+
      '<div class="usrs-tbl"><table class="tran-t"><thead><tr><th data-estilo="text-align:left">Activo</th><th><span class="pill pr1">P1</span></th><th><span class="pill pr2">P2</span></th><th><span class="pill pr3">P3</span></th><th><span class="pill pr4">P4</span></th><th>Sin dato</th><th class="tran-tot">Σ</th></tr></thead><tbody>'+
      top.map(function(r){return '<tr><td data-estilo="text-align:left;font-weight:500">'+esc(r.a)+'<span class="cat-sub">'+esc([r.amb,r.crit?"criticidad "+r.crit:""].filter(Boolean).join(" · "))+'</span></td>'+
        [1,2,3,4,"sin"].map(function(p){var n=r.c[p],f={act:r.a};f[k]=p==="sin"?"sin":String(p);
          return '<td class="tran-cel '+(n?"tran-click":"tran-cero")+'"'+(n?' data-go="'+esc(catEnlace(f))+'" role="button" tabindex="0" data-estilo="background:color-mix(in srgb,var(--accent) '+Math.round(10+n/mx*45)+'%,var(--panel))"':'')+'>'+(n||'·')+'</td>'}).join("")+
        '<td class="tran-tot">'+r.n+'</td></tr>'}).join("")+'</tbody></table></div>'+
      '<p data-estilo="font-size:12px;color:var(--muted);margin:8px 0 0">Hallazgos únicos por activo ('+it.length+' en '+filas.length+' activos'+(filas.length>12?'; se muestran los 12 con más urgencia, el resto en la cola':'')+'). Cada hallazgo pertenece a un solo despliegue, así que no hay doble conteo. Más hallazgos no equivale a más impacto de negocio.</p>';
    var sm=b.querySelector("#g-modo");if(sm)sm.addEventListener("change",function(){b._modo=sm.value;R.g_act(b)});
    b.querySelectorAll("[data-go]").forEach(function(x){function ir(){location.hash=x.dataset.go}x.addEventListener("click",ir);x.addEventListener("keydown",function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();ir()}})});
  },
  q_calidad:function(b){
    var d=dato("retroalimentacion-resumen");if(!d)return falla(b,"retroalimentacion-resumen");
    if(!d.total)return vacio(b,"Todavía nadie ha calificado una asesoría. Se hace desde la ficha de cada hallazgo («¿Te sirvió esta asesoría?»).");
    var pc=d.por_calificacion||{},col={util:"var(--ok)",parcial:"var(--warn)",incorrecta:"var(--bad)"};
    var mot=Object.keys(d.por_motivo||{}).filter(function(k){return d.por_motivo[k]}).sort(function(a,b){return d.por_motivo[b]-d.por_motivo[a]}),mx=Math.max(1,Math.max.apply(0,mot.map(function(k){return d.por_motivo[k]}).concat([0])));
    b.innerHTML='<div class="tran-ks">'+Object.keys(RETRO_CAL).map(function(k){return '<div class="cat-k"><span class="n" data-estilo="color:'+col[k]+'">'+(pc[k]||0)+'</span><span class="l">'+RETRO_CAL[k]+'</span></div>'}).join("")+'</div>'+
      (mot.length?'<h4 class="dec-h">Motivos más citados</h4>'+mot.map(function(k){var n=d.por_motivo[k];return '<div class="hbar"><span>'+esc(RETRO_MOT[k]||k)+'</span><div class="track"><div data-estilo="flex:'+n+';background:var(--p2)"></div><div data-estilo="flex:'+(mx-n)+'"></div></div><span class="v">'+n+'</span></div>'}).join(""):'')+
      '<p data-estilo="font-size:12px;color:var(--muted);margin:8px 0 0">'+d.total+' calificaciones de '+d.asesorias_calificadas+' asesorías (unidad: calificación de una persona). Mide la utilidad percibida, no la exactitud del motor; no cambia prioridades ni se envía al modelo.</p>';
  },
  r_hist:function(b){
    var d=dato("historial");if(!d)return falla(b,"historial");
    var cs=d.cohortes||[];if(!cs.length)return vacio(b,"Todavía no hay hallazgos detectados.");
    var tot=cs.reduce(function(a,c){return a+c.detectados},0);
    b.innerHTML=(d.suficiente?'':'<p class="ctx-aviso">Historia insuficiente para hablar de tendencia: '+cs.length+' día'+(cs.length===1?'':'s')+' de detección y '+d.dias_con_metricas+' de métricas (se requieren 14). Se muestran los hechos, sin interpretar mejora o deterioro.</p>')+
      '<div class="usrs-tbl"><table class="tran-t"><thead><tr><th data-estilo="text-align:left">Detectados el</th><th>Detectados</th><th>Siguen abiertos</th><th>Cerrados</th><th>Cambió su prioridad</th><th>Con decisión</th></tr></thead><tbody>'+
      cs.map(function(c){return '<tr><td data-estilo="text-align:left">'+esc(repFecha(c.dia))+'</td><td>'+c.detectados+'</td><td>'+c.abiertos+'</td><td>'+c.cerrados+'</td><td>'+c.con_cambio_prioridad+'</td><td>'+c.con_decision+'</td></tr>'}).join("")+
      '</tbody></table></div><p data-estilo="font-size:12px;color:var(--muted);margin:8px 0 0">'+tot+' hallazgos en '+cs.length+' cohortes; cada hallazgo cuenta una vez, en el día en que se detectó (no por cada corrida). Un cambio de prioridad es reclasificación, no reducción de riesgo.</p>';
  },
  s_salud:function(b){
    var d=dato("sistema/salud");if(!d)return falla(b,"sistema/salud");
    var it=d.items||[];if(!it.length)return vacio(b,"El flujo todavía no se ha ejecutado.");
    var EST={completa:["Integración completa","st-ok",IC.check],parcial:["Integración parcial","st-warn",IC.warn],fallida:["Falló","st-bad",IC.x],en_curso:["En curso","st-warn",IC.clock],desconocida:["Sin detalle","st-off",IC.warn]};
    var cnt={};it.forEach(function(x){cnt[x.integracion]=(cnt[x.integracion]||0)+1});
    var suc=it.filter(function(x){return x.estado==="SUCCEEDED"}).length;
    b.innerHTML='<p class="cat-cnt">Últimas <b>'+it.length+'</b> ejecuciones · Step Functions SUCCEEDED: <b>'+suc+'</b> · integración completa: <b>'+(cnt.completa||0)+'</b> · parcial: <b>'+(cnt.parcial||0)+'</b> · fallida: <b>'+(cnt.fallida||0)+'</b></p>'+
      '<ul class="list">'+it.map(function(x){var e=EST[x.integracion]||EST.desconocida,m=x.motor,a=x.agente,av=x.avisos,det=[];
        if(m)det.push("motor: "+(m.evaluados==null?"—":m.evaluados)+" evaluados"+(m.errores?", "+m.errores+" errores":""));
        if(a)det.push("agente: "+Object.keys(a.por_estado||{}).map(function(k){return a.por_estado[k]+" "+k.replace(/_/g," ")}).join(", ")+(a.casos!=null?" de "+a.casos:"")+(a.disponible===false?" · no disponible":""));
        if(av&&(av.mensajes||av.enviadas!=null))det.push("avisos: "+(av.enviadas!=null?av.enviadas+" enviados":av.mensajes+" preparados")+(av.fallidas?", "+av.fallidas+" fallidos":""));
        return '<li><span class="ico">'+e[2]+'</span><span class="t"><b>'+cuando(x.inicio)+' · '+(x.tipo==="resumen"?"resumen diario":"fuentes y motor")+'</b><span>'+esc(det.join(" · ")||"—")+'</span>'+
          ((x.motivos||[]).length?'<span data-estilo="display:block;color:var(--warn)">'+esc(x.motivos.join(" · "))+'</span>':'')+'</span><span class="pill '+e[1]+'">'+e[0]+'</span></li>'}).join("")+'</ul>'+
      '<p data-estilo="font-size:12px;color:var(--muted);margin:8px 0 0">'+esc(d.nota||"")+' Sin datos de costo por corrida: no se publican estimaciones como factura.</p>';
  },
  k_crit:function(b){kpi(b,0,"criticas")},
  k_kev:function(b){kpi(b,0,"kev")},
  k_epss:function(b){kpi(b,0,"epss_alto")},
  k_exp:function(b){kpi(b,0,"activos_expuestos",function(v,h){return v+'<span data-estilo="font-size:15px;color:var(--muted);font-weight:500"> de '+h.activos_total+'</span>'})},
  k_sin:function(b){kpi(b,0,"sin_registrar")},
  k_sla:function(b){kpi(b,0,"sla_por_vencer",null,{pie:"Vencen en 48 h"})},
  tendencia:function(b){
    var d=dato("tendencia");if(!d)return falla(b,"tendencia");
    var pts=d.puntos||[];
    if(!pts.length)return vacio(b,"Todavía no hay historial. La serie se arma con cada ejecución diaria del flujo.");
    var ser=[{n:"Crítica",c:"var(--p1)",v:pts.map(function(p){return p.criticas})},{n:"Alta",c:"var(--p2)",v:pts.map(function(p){return p.altas})},{n:"Media",c:"var(--p3)",v:pts.map(function(p){return p.medias})}];
    var lab=pts.map(function(p){return p.dia});
    b.innerHTML='<div class="legend">'+ser.map(function(s){return '<span><i data-estilo="background:'+s.c+'"></i>'+s.n+' · '+s.v[s.v.length-1]+'</span>'}).join("")+'</div><div class="chart"></div>'+
      (pts.length<2?'<p class="empty" data-estilo="padding:6px 0 0">Hay un solo día de historia. La línea aparece desde el segundo día.</p>':'');
    if(pts.length<2)return;
    var ch=b.querySelector(".chart");b._redraw=function(){drawLines(ch,ser,lab)};b._redraw();ro.observe(b);
  },
  prioridad:function(b){
    var r=dato("resumen");if(!r)return falla(b,"resumen");var h=r.hoy;
    var P=[[1,h.criticas],[2,h.altas],[3,h.medias],[4,h.bajas]],tot=P.reduce(function(a,p){return a+p[1]},0);
    if(!tot)return vacio(b,"No hay hallazgos abiertos.");
    b.innerHTML='<div class="bignums" data-estilo="margin-bottom:12px"><div><b>'+tot+'</b><span>Hallazgos abiertos</span></div><div><b>'+(h.criticas+h.altas)+'</b><span>Crítica o alta</span></div></div>'+
      '<div class="stack" role="img" aria-label="Distribución por prioridad">'+P.filter(function(p){return p[1]>0}).map(function(p){return '<div data-tip="<b>'+PRIO[p[0]][0]+'</b>'+p[1]+' hallazgos ('+Math.round(p[1]/tot*100)+'%)" data-estilo="flex:'+p[1]+';background:'+PRIO[p[0]][2]+'"></div>'}).join("")+'</div>'+
      '<ul class="list">'+P.map(function(p){return '<li><span class="pill '+PRIO[p[0]][1]+'">'+PRIO[p[0]][0]+'</span><span class="t"></span><b data-estilo="font-variant-numeric:tabular-nums">'+p[1]+'</b><span data-estilo="color:var(--muted);width:40px;text-align:right">'+Math.round(p[1]/tot*100)+'%</span></li>'}).join("")+'</ul>';
  },
  top:function(b){
    var d=dato("hallazgos");if(!d)return falla(b,"hallazgos");
    if(!d.items.length)return vacio(b,"No hay hallazgos abiertos. Cuando el cruce encuentre coincidencias aparecerán aquí.");
    b.innerHTML='<div class="tbl"><table><thead><tr><th>CVE</th><th>Activo</th><th class="num">CVSS</th><th class="num">EPSS</th><th>KEV</th><th>Prioridad</th><th>Estado</th><th>Asesoría</th></tr></thead><tbody>'+
      d.items.map(function(r,i){var p=PRIO[r.prioridad_final]||["Sin evaluar","pr4"];
        return '<tr><td class="mono">'+esc(r.cve)+'</td><td>'+esc(r.activo_codigo)+(r.expuesto_internet?' <span class="chip" data-estilo="padding:0 6px;font-size:11px">Internet</span>':'')+'</td><td class="num">'+(r.cvss==null?"—":Number(r.cvss).toFixed(1).replace(".",","))+'</td><td class="num">'+(r.epss==null?"—":Number(r.epss).toFixed(2).replace(".",","))+'</td><td>'+(r.en_kev?'<span class="pill st-bad">'+IC.warn+'Sí</span>':'<span data-estilo="color:var(--muted)">No</span>')+'</td><td><span class="pill '+p[1]+'">'+p[0]+'</span></td><td>'+esc(ESTADO[r.estado]||r.estado)+'</td><td><button class="btn sm" data-ase="'+i+'" aria-label="Ver la asesoría del agente para '+esc(r.cve)+'">Ver</button></td></tr>'}).join("")+'</tbody></table></div>';
    b.querySelectorAll("[data-ase]").forEach(function(bt){bt.addEventListener("click",function(){abrirAsesoria(d.items[+bt.dataset.ase],bt)})});
  },
  feeds:function(b){
    var c=dato("sistema/configuracion"),e=dato("sistema/ejecuciones");if(!c)return falla(b,"sistema/configuracion");
    var ult=e&&e.items&&e.items[0],ex=!ult?["st-off",IC.clock,"Sin ejecuciones"]:ult.estado==="SUCCEEDED"?["st-ok",IC.check,"Al día"]:ult.estado==="RUNNING"?["st-warn",IC.clock,"En curso"]:["st-bad",IC.x,"Falló"];
    function etq(f){return {"1h":"cada hora","6h":"cada 6 h","12h":"cada 12 h","24h":"diaria "+String(f.hora).padStart(2,"0")+":00 UTC","7d":"semanal"}[f.freq]}
    var items=Object.keys(FEED_META).map(function(k){var f=c.feeds[k],m=f.pausado?["st-off",IC.pause,"Pausada"]:ex;
      return '<li><span class="ico">'+IC.cloud+'</span><span class="t"><b>'+FEED_META[k].nombre+'</b><span>'+etq(f)+(ult?' · último flujo '+hace(ult.inicio):'')+'</span></span><span class="pill '+m[0]+'">'+m[1]+m[2]+'</span></li>'}).join("");
    items+='<li><span class="ico">'+IC.db+'</span><span class="t"><b>CMDB (Cartography)</b><span>cada '+c.cmdb.intervalo+' h</span></span></li>';
    b.innerHTML='<ul class="list">'+items+'</ul><div data-estilo="margin-top:12px"><a class="btn sm" href="#configuracion">Cambiar frecuencias</a></div>';
  },
  sinreg:function(b){
    var d=dato("recursos");if(!d)return falla(b,"recursos");
    if(!d.items.length)return vacio(b,"Todo lo que el CMDB encontró está registrado.");
    var adm=esAdmin();
    b.innerHTML='<ul class="list">'+d.items.map(function(r,i){return '<li><span class="ico">'+(TIPO_IC[r.tipo]||IC.box)+'</span><span class="t"><b class="mono" data-estilo="font-weight:500">'+esc(r.nombre)+'</b><span>'+esc(TIPO[r.tipo]||r.tipo)+(r.region?' · '+esc(r.region):'')+' · detectado '+hace(r.primera_vez)+'</span></span>'+(adm?'<button class="btn sm" data-reg="'+i+'">Registrar</button>':'')+'</li>'}).join("")+'</ul>';
    b.querySelectorAll("[data-reg]").forEach(function(x){x.addEventListener("click",function(){abrirAltaActivo(d.items[+x.dataset.reg])})});
  },
  corridas:function(b){
    var d=dato("sistema/ejecuciones");if(!d)return falla(b,"sistema/ejecuciones");
    if(!d.items.length)return vacio(b,"El flujo todavía no se ha ejecutado.");
    b.innerHTML='<ul class="list">'+d.items.slice(0,6).map(function(r){
      var ok=r.estado==="SUCCEEDED",en=r.estado==="RUNNING",cl=ok?"st-ok":en?"st-warn":"st-bad",tx=ok?"Correcta":en?"En curso":"Falló",ic=ok?IC.check:en?IC.clock:IC.x;
      var det=[r.fin?duracion(r.inicio,r.fin):"",r.motivo].filter(Boolean).join(" · ");
      return '<li><span class="ico">'+ic+'</span><span class="t"><b>'+cuando(r.inicio)+'</b><span>'+esc(det||"—")+'</span></span><span class="pill '+cl+'">'+tx+'</span></li>'}).join("")+'</ul>';
  },
  cmdbcob:function(b){
    var d=dato("cobertura");if(!d)return falla(b,"cobertura");
    if(!d.items.length)return vacio(b,"El CMDB todavía no ha descubierto recursos.");
    b.innerHTML='<div class="legend"><span><i data-estilo="background:var(--p2)"></i>Registrados</span><span><i data-estilo="background:var(--p4)"></i>Sin registrar</span></div>'+
      d.items.map(function(r){var ok=r.registrados,no=r.sin_registrar,t=TIPO[r.tipo]||r.tipo;return '<div class="hbar"><span>'+esc(t)+'</span><div class="track">'+(ok?'<div data-tip="<b>'+esc(t)+'</b>'+ok+' registrados" data-estilo="flex:'+ok+';background:var(--p2)"></div>':'')+(no?'<div data-tip="<b>'+esc(t)+'</b>'+no+' sin registrar" data-estilo="flex:'+no+';background:var(--p4)"></div>':'')+'</div><span class="v">'+ok+'/'+r.total+'</span></div>'}).join("");
  },
  ambiguos:function(b){
    var d=dato("ambiguos");if(!d)return falla(b,"ambiguos");
    if(!d.items.length)return vacio(b,esc(d.nota||"No hay casos ambiguos."));
    b.innerHTML='<ul class="list">'+d.items.map(function(r){return '<li><span class="ico">'+IC.warn+'</span><span class="t"><b class="mono" data-estilo="font-weight:500">'+esc(r.cve)+'</b><span>'+esc(r.activo)+' · '+esc(r.motivo)+'</span></span></li>'}).join("")+'</ul><p data-estilo="margin:12px 0 0;font-size:12px;color:var(--muted)">El agente los revisa y propone una decisión.</p>';
  },
  porcrit:function(b){
    var d=dato("por-criticidad");if(!d)return falla(b,"por-criticidad");
    if(!d.items.length)return vacio(b,"No hay hallazgos abiertos.");
    var nom={5:"Crítica",4:"Alta",3:"Media",2:"Baja",1:"Muy baja"},mx=Math.max.apply(0,d.items.map(function(r){return r.total}));
    b.innerHTML=d.items.map(function(r){var n=nom[r.criticidad]||("Nivel "+r.criticidad);return '<div class="hbar"><span>'+n+'</span><div class="track"><div data-tip="<b>Activos de criticidad '+n.toLowerCase()+'</b>'+r.total+' hallazgos abiertos" data-estilo="flex:'+r.total+';background:var(--accent)"></div><div data-estilo="flex:'+(mx-r.total)+';background:transparent"></div></div><span class="v">'+r.total+'</span></div>'}).join("");
  }
};

/* ---------- vistas ---------- */
var main=$("#main");
function pintaUsuario(){
  var u=$("#usuario");if(!u)return;
  if(DEMO){u.innerHTML='<span class="chip">Modo demostración</span>';return}
  u.innerHTML=AUTH?'<span data-estilo="overflow-wrap:anywhere">'+esc(AUTH.correo)+'</span><span class="chip">'+(esAdmin()?"Administrador":"Solo lectura")+'</span><button class="btn sm" id="salir">Cerrar sesión</button>':'';
  var s=$("#salir");if(s)s.addEventListener("click",cerrarSesion);
}
function viewPanel(forzar){
  if(forzar)cache={};
  var vis=S.layout.filter(function(x){return x.on});
  main.innerHTML='<div class="top"><div><h1>Panel de hallazgos</h1><p id="sub">Hallazgos que cruzan las fuentes con el inventario de Lyft.</p></div>'+
    '<div class="acts">'+(DEMO?'<span class="chip">Datos de ejemplo</span>':'')+
    '<button class="iconbtn" id="act" title="Actualizar" aria-label="Actualizar">'+IC.refresh+'</button>'+
    '<button class="iconbtn" id="tema" title="Cambiar tema" aria-label="Cambiar tema">'+IC.sun+'</button>'+
    '<button class="btn '+(editando?'pri':'')+'" id="edit">'+IC.edit+(editando?'Listo':'Personalizar')+'</button></div></div>'+
    (editando?'<div class="editbar"><div class="row"><p><b>Estás personalizando tu panel.</b> Arrastra un widget para moverlo, cambia su tamaño o quítalo. Se guarda solo, y solo en este navegador.</p><button class="btn sm" id="reset">Restablecer panel</button></div>'+
      '<div class="pickers" role="group" aria-label="Widgets visibles">'+S.layout.map(function(x){return '<label class="pick '+(x.on?'on':'')+'"><input type="checkbox" data-w="'+x.id+'" '+(x.on?'checked':'')+'>'+WIDGETS[x.id].t+'</label>'}).join("")+'</div></div>':'')+
    '<div class="grid '+(editando?'edit':'')+'" id="grid"></div>'+(vis.length?'':'<p class="empty">No hay widgets visibles. Pulsa Personalizar para agregar.</p>');
  var grid=$("#grid");
  vis.forEach(function(x){
    var d=WIDGETS[x.id],el=document.createElement("section");
    el.className="w "+(d.kpi?"kpi":"card");el.style.setProperty("--span",x.span);el.dataset.id=x.id;
    var head=d.kpi?'<div class="klabel"><span>'+d.t+'</span></div>':'<div class="wh"><div><h2>'+d.t+'</h2><span class="src">'+d.src+'</span></div>'+(x.id==="tendencia"?'<select class="sel" id="rango" aria-label="Rango de tiempo"><option value="7">7 días</option><option value="30">30 días</option><option value="90">90 días</option></select>':'')+'</div>';
    el.innerHTML='<div class="tools">'+
      '<button class="grab" title="Arrastrar" aria-label="Arrastrar '+d.t+'">'+IC.grip+'</button>'+
      '<button data-a="prev" title="Mover antes" aria-label="Mover antes">'+IC.left+'</button><button data-a="next" title="Mover después" aria-label="Mover después">'+IC.right+'</button>'+
      '<button data-a="min" title="Más angosto" aria-label="Más angosto">'+IC.minus+'</button><button data-a="mas" title="Más ancho" aria-label="Más ancho">'+IC.plus+'</button>'+
      '<button data-a="hide" title="Quitar" aria-label="Quitar">'+IC.eyeoff+'</button></div>'+head+'<div class="wbody"><p class="empty" data-estilo="padding:14px 0">Cargando…</p></div>';
    if(editando){
      el.draggable=true;
      el.addEventListener("dragstart",function(e){dragId=x.id;el.classList.add("dragging");try{e.dataTransfer.setData("text/plain",x.id);e.dataTransfer.effectAllowed="move"}catch(_){}});
      el.addEventListener("dragend",function(){dragId=null;el.classList.remove("dragging");grid.querySelectorAll(".dragover").forEach(function(n){n.classList.remove("dragover")})});
      el.addEventListener("dragover",function(e){if(dragId&&dragId!==x.id){e.preventDefault();el.classList.add("dragover")}});
      el.addEventListener("dragleave",function(){el.classList.remove("dragover")});
      el.addEventListener("drop",function(e){e.preventDefault();if(dragId)mover(dragId,x.id)});
      el.querySelector(".tools").addEventListener("click",function(e){var a=e.target.closest("[data-a]");if(!a)return;acc(x.id,a.dataset.a)});
    }
    grid.appendChild(el);
  });
  var rg=$("#rango");if(rg){rg.value=String(S.rango);rg.addEventListener("change",function(){S.rango=+rg.value;save();viewPanel()})}
  $("#edit").addEventListener("click",function(){editando=!editando;viewPanel()});
  $("#act").addEventListener("click",function(){viewPanel(true)});
  $("#tema").addEventListener("click",function(){var dark=matchMedia("(prefers-color-scheme: dark)").matches,cur=S.tema==="auto"?(dark?"dark":"light"):S.tema;S.tema=cur==="dark"?"light":"dark";save();applyTheme()});
  var rs=$("#reset");if(rs)rs.addEventListener("click",function(){S.layout=defLayout();S.rango=30;save();viewPanel();toast("Panel restablecido.")});
  main.querySelectorAll("[data-w]").forEach(function(c){c.addEventListener("change",function(){var x=S.layout.filter(function(q){return q.id===c.dataset.w})[0];x.on=c.checked;save();viewPanel()})});
  /* los datos llegan despues: cada widget se pinta cuando todo respondio */
  var corrida=++corridaN;
  cargar().then(function(){
    if(corrida!==corridaN||!$("#grid"))return;
    ro.disconnect();
    grid.querySelectorAll(".w").forEach(function(el){var b=el.querySelector(".wbody");b._redraw=null;b.innerHTML="";R[el.dataset.id](b);
      var go=WIDGETS[el.dataset.id].go;
      if(go&&!editando&&dato("resumen")){var a=document.createElement("a");a.className="btn sm";a.href=catEnlace(go);a.textContent="Ver hallazgos";a.style.marginTop="8px";b.appendChild(a)}});
    var e=dato("sistema/ejecuciones"),sub=$("#sub");
    if(sub)sub.textContent="Hallazgos que cruzan las fuentes con el inventario de Lyft."+(e&&e.items&&e.items[0]?" Último flujo: "+hace(e.items[0].inicio)+".":"");
  });
}
var corridaN=0;
function mover(id,antes){
  var i=S.layout.map(function(x){return x.id}).indexOf(id),it=S.layout.splice(i,1)[0],j=S.layout.findIndex(function(x){return x.id===antes});
  S.layout.splice(j,0,it);save();viewPanel();
}
function acc(id,a){
  var vis=S.layout.filter(function(x){return x.on}),x=S.layout.filter(function(q){return q.id===id})[0],sp=WIDGETS[id].spans,k=sp.indexOf(x.span);
  if(a==="hide"){x.on=false}
  else if(a==="min"&&k>0){x.span=sp[k-1]}
  else if(a==="mas"&&k<sp.length-1){x.span=sp[k+1]}
  else if(a==="prev"||a==="next"){var vi=vis.indexOf(x),o=vis[vi+(a==="prev"?-1:1)];if(!o)return;
    var i=S.layout.indexOf(x),j=S.layout.indexOf(o);S.layout[i]=o;S.layout[j]=x}
  save();viewPanel();
}

/* ---------- configuracion ---------- */
function expr(f){return {"1h":"rate(1 hour)","6h":"rate(6 hours)","12h":"rate(12 hours)","24h":"cron(MIN "+f.hora+" * * ? *)","7d":"cron(MIN "+f.hora+" ? * "+f.dow+" *)"}[f.freq]}
var MINUTO={nvd:0,epss:15,osv:30};
function ventana(f){return {"1h":1,"6h":6,"12h":12,"24h":24,"7d":168}[f.freq]+2}
function viewConfig(){
  main.innerHTML='<div class="top"><div><h1>Configuración</h1></div></div><p class="empty">Cargando…</p>';
  api("sistema/configuracion").then(function(c){
    var ej=null;return api("sistema/ejecuciones").catch(function(){return {items:[]}}).then(function(e){ej=e;pintaConfig(clone(c),ej)});
  },function(e){main.innerHTML='<div class="top"><div><h1>Configuración</h1></div></div><p class="empty">'+esc(e.message)+'<br><button class="btn sm" data-estilo="margin-top:10px" id="rc">Reintentar</button></p>';$("#rc").addEventListener("click",viewConfig)});
}
function pintaConfig(draft,ej){
  var admin=esAdmin(),dirty=false,dis=admin?"":" disabled";
  var ult=ej.items&&ej.items[0];
  var hrs="";for(var h=0;h<24;h++)hrs+='<option value="'+h+'">'+String(h).padStart(2,"0")+':00 UTC</option>';
  var dows=[["MON","Lunes"],["TUE","Martes"],["WED","Miércoles"],["THU","Jueves"],["FRI","Viernes"],["SAT","Sábado"],["SUN","Domingo"]];
  main.innerHTML='<div class="top"><div><h1>Configuración</h1><p>Elige cada cuánto se consultan las fuentes y cuándo se te avisa. Los cambios se aplican al pulsar Guardar.</p></div>'+(DEMO?'<div class="acts"><span class="chip">Datos de ejemplo</span></div>':'')+'</div>'+
  (admin?'':'<div class="editbar" data-estilo="border-style:solid"><p>Tu cuenta es de solo lectura. Pide a un administrador que cambie la configuración.</p></div>')+
  '<section class="sect"><h2>Fuentes de vulnerabilidades</h2><p>Cada fuente tiene su propio horario. Después de cada descarga corren la normalización, la carga y el cruce con el inventario.'+(ult?' Último flujo: '+cuando(ult.inicio)+'.':'')+'</p><div id="feedsBox"></div></section>'+
  '<section class="sect"><h2>CMDB</h2><p>Cartography revisa tu cuenta de AWS y compara lo que existe con el inventario registrado.</p><div class="fields"><label class="fld">Sincronizar<select id="cm"'+dis+'><option value="1">Cada hora</option><option value="3">Cada 3 horas</option><option value="6">Cada 6 horas</option><option value="12">Cada 12 horas</option><option value="24">Una vez al día</option></select></label></div></section>'+
  '<section class="sect"><h2>Alertas en Slack</h2><p>El panel muestra todo. Slack solo recibe lo que superes aquí. Se avisa una sola vez por hallazgo, después de cada descarga.</p><div class="fields">'+
    '<label class="sw"><input type="checkbox" id="al-on"'+dis+'> Enviar alertas a Slack</label>'+
    '<label class="fld">Canal<input type="text" id="al-ch" maxlength="80"'+dis+'></label>'+
    '<label class="fld">Prioridad mínima<select id="al-pr"'+dis+'><option value="critica">Crítica</option><option value="alta">Alta</option><option value="media">Media</option><option value="baja">Baja (todas)</option></select></label>'+
    '<label class="fld">EPSS mínimo: <b id="al-epv" data-estilo="color:var(--fg)"></b><input type="range" id="al-ep" min="0" max="1" step="0.05"'+dis+'></label>'+
    '<label class="sw"><input type="checkbox" id="al-kev"'+dis+'> Solo vulnerabilidades en KEV</label>'+
    '<label class="sw"><input type="checkbox" id="al-rs"'+dis+'> Resumen diario</label>'+
    '<label class="fld">Hora del resumen<select id="al-h"'+dis+'>'+hrs+'</select></label>'+
    '<button type="button" class="btn sm" id="al-test"'+dis+'>Enviar mensaje de prueba</button></div></section>'+
  '<section class="sect"><h2>Apariencia</h2><p>El tema y la disposición del panel se guardan solo en este navegador.</p><div class="fields"><label class="fld">Tema<select id="tm"><option value="auto">Igual que el sistema</option><option value="light">Claro</option><option value="dark">Oscuro</option></select></label><button class="btn sm" id="rp">Restablecer panel</button></div></section>'+
  (admin?'<div class="savebar"><span id="dirty" data-estilo="color:var(--muted);font-size:13px"></span><button class="btn" id="desc" disabled>Descartar</button><button class="btn pri" id="guard" disabled>Guardar y aplicar</button></div>':'');
  function marca(){if(!admin)return;dirty=true;$("#guard").disabled=false;$("#desc").disabled=false;$("#dirty").textContent="Cambios sin guardar"}
  function pintaFeeds(){
    var box=$("#feedsBox");box.innerHTML=Object.keys(FEED_META).map(function(k){var f=draft.feeds[k],m=FEED_META[k];
      return '<div class="feedcard" data-k="'+k+'"><div><h3>'+m.nombre+'</h3><div class="meta">'+m.desc+'</div></div>'+
      '<div><div class="fields">'+
      '<label class="fld">Frecuencia<select data-f="freq"'+dis+'>'+FREQS.map(function(q){return '<option value="'+q[0]+'"'+(q[0]===f.freq?' selected':'')+'>'+q[1]+'</option>'}).join("")+'</select></label>'+
      (f.freq==="7d"?'<label class="fld">Día<select data-f="dow"'+dis+'>'+dows.map(function(q){return '<option value="'+q[0]+'"'+(q[0]===f.dow?' selected':'')+'>'+q[1]+'</option>'}).join("")+'</select></label>':'')+
      (f.freq==="24h"||f.freq==="7d"?'<label class="fld">Hora<select data-f="hora"'+dis+'>'+hrs.replace('value="'+f.hora+'"','value="'+f.hora+'" selected')+'</select></label>':'')+
      '<label class="sw"><input type="checkbox" data-f="pausado" '+(f.pausado?'checked':'')+dis+'> Pausar</label>'+
      '<button class="btn sm" data-run="'+k+'"'+dis+'>Ejecutar ahora</button></div>'+
      '<div data-estilo="margin-top:6px"><span class="code">'+(f.pausado?'Pausada: no se programa ninguna ejecución':expr(f).replace("MIN",MINUTO[k]))+'</span> <span class="meta">Descarga los cambios de las últimas '+ventana(f)+' h para no perder datos entre ejecuciones. Cada fuente arranca a un minuto distinto.</span></div></div></div>'}).join("");
    box.querySelectorAll(".feedcard").forEach(function(c){var k=c.dataset.k;
      c.querySelectorAll("[data-f]").forEach(function(i){i.addEventListener("change",function(){var p=i.dataset.f;draft.feeds[k][p]=i.type==="checkbox"?i.checked:(p==="hora"?+i.value:i.value);marca();pintaFeeds()})});
      c.querySelector("[data-run]").addEventListener("click",function(ev){var bt=ev.currentTarget;bt.disabled=true;
        api("sistema/ejecutar",{method:"POST",body:{fuente:k}}).then(function(){cache={};toast("Descarga de "+FEED_META[k].nombre+" iniciada. Mira el avance en el panel.")},function(e){toast(e.message)}).then(function(){bt.disabled=!admin})});
    });
  }
  pintaFeeds();
  $("#cm").value=String(draft.cmdb.intervalo);$("#cm").addEventListener("change",function(){draft.cmdb.intervalo=+this.value;marca()});
  var A=draft.alertas;
  $("#al-on").checked=A.slack;$("#al-ch").value=A.canal;$("#al-pr").value=A.minPrio;$("#al-ep").value=A.epss;$("#al-epv").textContent=String(A.epss).replace(".",",");$("#al-kev").checked=A.soloKev;$("#al-rs").checked=A.resumen;$("#al-h").value=String(A.hora);
  [["al-on","slack","checked"],["al-ch","canal","value"],["al-pr","minPrio","value"],["al-kev","soloKev","checked"],["al-rs","resumen","checked"]].forEach(function(q){var e=$("#"+q[0]);e.addEventListener("input",function(){A[q[1]]=e[q[2]];marca()})});
  $("#al-ep").addEventListener("input",function(){A.epss=+this.value;$("#al-epv").textContent=String(A.epss).replace(".",",");marca()});
  $("#al-h").addEventListener("change",function(){A.hora=+this.value;marca()});
  $("#al-test").addEventListener("click",function(){var bt=this;bt.disabled=true;
    api("sistema/probar-slack",{method:"POST"}).then(function(r){toast(r.ok||DEMO?"Mensaje de prueba enviado a Slack.":"Slack no confirmó la entrega ("+r.estado+").")},function(e){toast(e.message)}).then(function(){bt.disabled=!admin})});
  $("#tm").value=S.tema;$("#tm").addEventListener("change",function(){S.tema=this.value;save();applyTheme()});
  $("#rp").addEventListener("click",function(){S.layout=defLayout();S.rango=30;save();toast("Panel restablecido.")});
  if(admin){
    $("#guard").addEventListener("click",function(){
      var bt=this;bt.disabled=true;
      var cuerpo={feeds:{},cmdb:{intervalo:draft.cmdb.intervalo},alertas:draft.alertas};
      Object.keys(FEED_META).forEach(function(k){var f=draft.feeds[k];cuerpo.feeds[k]={freq:f.freq,hora:f.hora,dow:f.dow,pausado:!!f.pausado}});
      api("sistema/configuracion",{method:"PUT",body:cuerpo}).then(function(r){
        cache={};var mal=Object.keys(r.aplicado||{}).filter(function(k){return r.aplicado[k]==="error"});
        toast(mal.length?"Se guardó, pero no se pudo aplicar en: "+mal.join(", ")+".":"Guardado y aplicado.");
        $("#desc").disabled=true;$("#dirty").textContent="";dirty=false;
      },function(e){bt.disabled=false;toast(e.message)});
    });
    $("#desc").addEventListener("click",viewConfig);
  }
}

/* ---------- inicio de sesion ---------- */
function campo(id,tipo,etq,icono,auto,extra){
  return '<label class="lg-f"><span class="vh">'+etq+'</span><span class="lg-i">'+icono+'</span><input id="'+id+'" type="'+tipo+'" placeholder="'+etq+'" autocomplete="'+auto+'" required '+(extra||"")+'>'+
    (tipo==="password"?'<button type="button" class="lg-eye" data-ver="'+id+'" aria-label="Mostrar contraseña">'+IC.eye+'</button>':'')+'</label>';
}
function cajaAcceso(titulo,sub,cuerpo){
  document.body.classList.add("sinsesion");
  main.innerHTML='<div class="lg-wrap"><div class="lg-card"><div class="lg-logo" aria-hidden="true">'+IC.shield+'</div><h1>'+titulo+'</h1><p class="lg-sub">'+sub+'</p>'+cuerpo+'</div>'+
    '<p class="lg-pie">Acceso solo para personal autorizado de Lyft.</p></div>';
  main.querySelectorAll("[data-ver]").forEach(function(b){b.addEventListener("click",function(){
    var i=$("#"+b.dataset.ver),ver=i.type==="password";i.type=ver?"text":"password";b.setAttribute("aria-label",ver?"Ocultar contraseña":"Mostrar contraseña")})});
}
function aviso(txt,ok){var e=$("#av");e.className=ok?"ok":"aviso";e.textContent=txt;e.hidden=!txt}
function viewLogin(){
  cajaAcceso("Iniciar sesión","Threat Intelligence · Lyft",
    '<form id="lf" class="lg-form">'+campo("lu","text","Usuario o correo",IC.user,"username")+campo("lp","password","Contraseña",IC.lock,"current-password")+
    '<p id="av" class="aviso" role="alert" hidden></p><button class="lg-go" type="submit" id="lb">Entrar</button>'+
    '<button type="button" class="lg-link" id="olv">¿Olvidaste tu contraseña?</button></form>');
  $("#olv").addEventListener("click",viewOlvido);
  $("#lf").addEventListener("submit",function(ev){
    ev.preventDefault();aviso("");var bt=$("#lb");bt.disabled=true;
    var u=$("#lu").value.trim(),p=$("#lp").value;
    cognito("InitiateAuth",{AuthFlow:"USER_PASSWORD_AUTH",ClientId:CFG.clientId,AuthParameters:{USERNAME:u,PASSWORD:p}}).then(function(j){
      return tras(j,u);
    }).catch(function(e){bt.disabled=false;aviso(/NotAuthorized|UserNotFound/.test(e.tipo||"")?"Usuario o contraseña incorrectos.":"No se pudo iniciar sesión. Intenta de nuevo.")});
  });
}
function nuevaClave(usuario,sesion){
  cajaAcceso("Elige tu contraseña","Es tu primer ingreso. Usa al menos 10 caracteres, con mayúsculas, minúsculas y números.",
    '<form id="nf" class="lg-form">'+campo("n1","password","Contraseña nueva",IC.lock,"new-password",'minlength="10"')+campo("n2","password","Repite la contraseña",IC.lock,"new-password",'minlength="10"')+
    '<p id="av" class="aviso" role="alert" hidden></p><button class="lg-go" type="submit" id="nb">Guardar y entrar</button></form>');
  $("#nf").addEventListener("submit",function(ev){
    ev.preventDefault();aviso("");
    if($("#n1").value!==$("#n2").value){aviso("Las contraseñas no coinciden.");return}
    var bt=$("#nb");bt.disabled=true;
    cognito("RespondToAuthChallenge",{ChallengeName:"NEW_PASSWORD_REQUIRED",ClientId:CFG.clientId,Session:sesion,ChallengeResponses:{USERNAME:usuario,NEW_PASSWORD:$("#n1").value}})
    .then(function(j){return tras(j,usuario)})
    .catch(function(e){bt.disabled=false;aviso(/InvalidPassword/.test(e.tipo||"")?"La contraseña no cumple los requisitos.":"No se pudo guardar. Intenta de nuevo.")});
  });
}
/* C-1b: generador de QR incrustado, sin red ni dependencias externas. qrcode-generator 1.4.4 (Kazuhiko Arase, licencia MIT),
   copiado sin cambios; integridad npm sha512-HM7yY8O2ilqhmULxGMpcHSF1EhJJ9yBj8gvDEuZ6M+KGJ0YY2hKpnXvRD+hZPLrDVck3ExIGhmPtSdcjC+guuw== */
var QR=(function(){
//---------------------------------------------------------------------
//
// QR Code Generator for JavaScript
//
// Copyright (c) 2009 Kazuhiko Arase
//
// URL: http://www.d-project.com/
//
// Licensed under the MIT license:
//  http://www.opensource.org/licenses/mit-license.php
//
// The word 'QR Code' is registered trademark of
// DENSO WAVE INCORPORATED
//  http://www.denso-wave.com/qrcode/faqpatent-e.html
//
//---------------------------------------------------------------------

var qrcode = function() {

  //---------------------------------------------------------------------
  // qrcode
  //---------------------------------------------------------------------

  /**
   * qrcode
   * @param typeNumber 1 to 40
   * @param errorCorrectionLevel 'L','M','Q','H'
   */
  var qrcode = function(typeNumber, errorCorrectionLevel) {

    var PAD0 = 0xEC;
    var PAD1 = 0x11;

    var _typeNumber = typeNumber;
    var _errorCorrectionLevel = QRErrorCorrectionLevel[errorCorrectionLevel];
    var _modules = null;
    var _moduleCount = 0;
    var _dataCache = null;
    var _dataList = [];

    var _this = {};

    var makeImpl = function(test, maskPattern) {

      _moduleCount = _typeNumber * 4 + 17;
      _modules = function(moduleCount) {
        var modules = new Array(moduleCount);
        for (var row = 0; row < moduleCount; row += 1) {
          modules[row] = new Array(moduleCount);
          for (var col = 0; col < moduleCount; col += 1) {
            modules[row][col] = null;
          }
        }
        return modules;
      }(_moduleCount);

      setupPositionProbePattern(0, 0);
      setupPositionProbePattern(_moduleCount - 7, 0);
      setupPositionProbePattern(0, _moduleCount - 7);
      setupPositionAdjustPattern();
      setupTimingPattern();
      setupTypeInfo(test, maskPattern);

      if (_typeNumber >= 7) {
        setupTypeNumber(test);
      }

      if (_dataCache == null) {
        _dataCache = createData(_typeNumber, _errorCorrectionLevel, _dataList);
      }

      mapData(_dataCache, maskPattern);
    };

    var setupPositionProbePattern = function(row, col) {

      for (var r = -1; r <= 7; r += 1) {

        if (row + r <= -1 || _moduleCount <= row + r) continue;

        for (var c = -1; c <= 7; c += 1) {

          if (col + c <= -1 || _moduleCount <= col + c) continue;

          if ( (0 <= r && r <= 6 && (c == 0 || c == 6) )
              || (0 <= c && c <= 6 && (r == 0 || r == 6) )
              || (2 <= r && r <= 4 && 2 <= c && c <= 4) ) {
            _modules[row + r][col + c] = true;
          } else {
            _modules[row + r][col + c] = false;
          }
        }
      }
    };

    var getBestMaskPattern = function() {

      var minLostPoint = 0;
      var pattern = 0;

      for (var i = 0; i < 8; i += 1) {

        makeImpl(true, i);

        var lostPoint = QRUtil.getLostPoint(_this);

        if (i == 0 || minLostPoint > lostPoint) {
          minLostPoint = lostPoint;
          pattern = i;
        }
      }

      return pattern;
    };

    var setupTimingPattern = function() {

      for (var r = 8; r < _moduleCount - 8; r += 1) {
        if (_modules[r][6] != null) {
          continue;
        }
        _modules[r][6] = (r % 2 == 0);
      }

      for (var c = 8; c < _moduleCount - 8; c += 1) {
        if (_modules[6][c] != null) {
          continue;
        }
        _modules[6][c] = (c % 2 == 0);
      }
    };

    var setupPositionAdjustPattern = function() {

      var pos = QRUtil.getPatternPosition(_typeNumber);

      for (var i = 0; i < pos.length; i += 1) {

        for (var j = 0; j < pos.length; j += 1) {

          var row = pos[i];
          var col = pos[j];

          if (_modules[row][col] != null) {
            continue;
          }

          for (var r = -2; r <= 2; r += 1) {

            for (var c = -2; c <= 2; c += 1) {

              if (r == -2 || r == 2 || c == -2 || c == 2
                  || (r == 0 && c == 0) ) {
                _modules[row + r][col + c] = true;
              } else {
                _modules[row + r][col + c] = false;
              }
            }
          }
        }
      }
    };

    var setupTypeNumber = function(test) {

      var bits = QRUtil.getBCHTypeNumber(_typeNumber);

      for (var i = 0; i < 18; i += 1) {
        var mod = (!test && ( (bits >> i) & 1) == 1);
        _modules[Math.floor(i / 3)][i % 3 + _moduleCount - 8 - 3] = mod;
      }

      for (var i = 0; i < 18; i += 1) {
        var mod = (!test && ( (bits >> i) & 1) == 1);
        _modules[i % 3 + _moduleCount - 8 - 3][Math.floor(i / 3)] = mod;
      }
    };

    var setupTypeInfo = function(test, maskPattern) {

      var data = (_errorCorrectionLevel << 3) | maskPattern;
      var bits = QRUtil.getBCHTypeInfo(data);

      // vertical
      for (var i = 0; i < 15; i += 1) {

        var mod = (!test && ( (bits >> i) & 1) == 1);

        if (i < 6) {
          _modules[i][8] = mod;
        } else if (i < 8) {
          _modules[i + 1][8] = mod;
        } else {
          _modules[_moduleCount - 15 + i][8] = mod;
        }
      }

      // horizontal
      for (var i = 0; i < 15; i += 1) {

        var mod = (!test && ( (bits >> i) & 1) == 1);

        if (i < 8) {
          _modules[8][_moduleCount - i - 1] = mod;
        } else if (i < 9) {
          _modules[8][15 - i - 1 + 1] = mod;
        } else {
          _modules[8][15 - i - 1] = mod;
        }
      }

      // fixed module
      _modules[_moduleCount - 8][8] = (!test);
    };

    var mapData = function(data, maskPattern) {

      var inc = -1;
      var row = _moduleCount - 1;
      var bitIndex = 7;
      var byteIndex = 0;
      var maskFunc = QRUtil.getMaskFunction(maskPattern);

      for (var col = _moduleCount - 1; col > 0; col -= 2) {

        if (col == 6) col -= 1;

        while (true) {

          for (var c = 0; c < 2; c += 1) {

            if (_modules[row][col - c] == null) {

              var dark = false;

              if (byteIndex < data.length) {
                dark = ( ( (data[byteIndex] >>> bitIndex) & 1) == 1);
              }

              var mask = maskFunc(row, col - c);

              if (mask) {
                dark = !dark;
              }

              _modules[row][col - c] = dark;
              bitIndex -= 1;

              if (bitIndex == -1) {
                byteIndex += 1;
                bitIndex = 7;
              }
            }
          }

          row += inc;

          if (row < 0 || _moduleCount <= row) {
            row -= inc;
            inc = -inc;
            break;
          }
        }
      }
    };

    var createBytes = function(buffer, rsBlocks) {

      var offset = 0;

      var maxDcCount = 0;
      var maxEcCount = 0;

      var dcdata = new Array(rsBlocks.length);
      var ecdata = new Array(rsBlocks.length);

      for (var r = 0; r < rsBlocks.length; r += 1) {

        var dcCount = rsBlocks[r].dataCount;
        var ecCount = rsBlocks[r].totalCount - dcCount;

        maxDcCount = Math.max(maxDcCount, dcCount);
        maxEcCount = Math.max(maxEcCount, ecCount);

        dcdata[r] = new Array(dcCount);

        for (var i = 0; i < dcdata[r].length; i += 1) {
          dcdata[r][i] = 0xff & buffer.getBuffer()[i + offset];
        }
        offset += dcCount;

        var rsPoly = QRUtil.getErrorCorrectPolynomial(ecCount);
        var rawPoly = qrPolynomial(dcdata[r], rsPoly.getLength() - 1);

        var modPoly = rawPoly.mod(rsPoly);
        ecdata[r] = new Array(rsPoly.getLength() - 1);
        for (var i = 0; i < ecdata[r].length; i += 1) {
          var modIndex = i + modPoly.getLength() - ecdata[r].length;
          ecdata[r][i] = (modIndex >= 0)? modPoly.getAt(modIndex) : 0;
        }
      }

      var totalCodeCount = 0;
      for (var i = 0; i < rsBlocks.length; i += 1) {
        totalCodeCount += rsBlocks[i].totalCount;
      }

      var data = new Array(totalCodeCount);
      var index = 0;

      for (var i = 0; i < maxDcCount; i += 1) {
        for (var r = 0; r < rsBlocks.length; r += 1) {
          if (i < dcdata[r].length) {
            data[index] = dcdata[r][i];
            index += 1;
          }
        }
      }

      for (var i = 0; i < maxEcCount; i += 1) {
        for (var r = 0; r < rsBlocks.length; r += 1) {
          if (i < ecdata[r].length) {
            data[index] = ecdata[r][i];
            index += 1;
          }
        }
      }

      return data;
    };

    var createData = function(typeNumber, errorCorrectionLevel, dataList) {

      var rsBlocks = QRRSBlock.getRSBlocks(typeNumber, errorCorrectionLevel);

      var buffer = qrBitBuffer();

      for (var i = 0; i < dataList.length; i += 1) {
        var data = dataList[i];
        buffer.put(data.getMode(), 4);
        buffer.put(data.getLength(), QRUtil.getLengthInBits(data.getMode(), typeNumber) );
        data.write(buffer);
      }

      // calc num max data.
      var totalDataCount = 0;
      for (var i = 0; i < rsBlocks.length; i += 1) {
        totalDataCount += rsBlocks[i].dataCount;
      }

      if (buffer.getLengthInBits() > totalDataCount * 8) {
        throw 'code length overflow. ('
          + buffer.getLengthInBits()
          + '>'
          + totalDataCount * 8
          + ')';
      }

      // end code
      if (buffer.getLengthInBits() + 4 <= totalDataCount * 8) {
        buffer.put(0, 4);
      }

      // padding
      while (buffer.getLengthInBits() % 8 != 0) {
        buffer.putBit(false);
      }

      // padding
      while (true) {

        if (buffer.getLengthInBits() >= totalDataCount * 8) {
          break;
        }
        buffer.put(PAD0, 8);

        if (buffer.getLengthInBits() >= totalDataCount * 8) {
          break;
        }
        buffer.put(PAD1, 8);
      }

      return createBytes(buffer, rsBlocks);
    };

    _this.addData = function(data, mode) {

      mode = mode || 'Byte';

      var newData = null;

      switch(mode) {
      case 'Numeric' :
        newData = qrNumber(data);
        break;
      case 'Alphanumeric' :
        newData = qrAlphaNum(data);
        break;
      case 'Byte' :
        newData = qr8BitByte(data);
        break;
      case 'Kanji' :
        newData = qrKanji(data);
        break;
      default :
        throw 'mode:' + mode;
      }

      _dataList.push(newData);
      _dataCache = null;
    };

    _this.isDark = function(row, col) {
      if (row < 0 || _moduleCount <= row || col < 0 || _moduleCount <= col) {
        throw row + ',' + col;
      }
      return _modules[row][col];
    };

    _this.getModuleCount = function() {
      return _moduleCount;
    };

    _this.make = function() {
      if (_typeNumber < 1) {
        var typeNumber = 1;

        for (; typeNumber < 40; typeNumber++) {
          var rsBlocks = QRRSBlock.getRSBlocks(typeNumber, _errorCorrectionLevel);
          var buffer = qrBitBuffer();

          for (var i = 0; i < _dataList.length; i++) {
            var data = _dataList[i];
            buffer.put(data.getMode(), 4);
            buffer.put(data.getLength(), QRUtil.getLengthInBits(data.getMode(), typeNumber) );
            data.write(buffer);
          }

          var totalDataCount = 0;
          for (var i = 0; i < rsBlocks.length; i++) {
            totalDataCount += rsBlocks[i].dataCount;
          }

          if (buffer.getLengthInBits() <= totalDataCount * 8) {
            break;
          }
        }

        _typeNumber = typeNumber;
      }

      makeImpl(false, getBestMaskPattern() );
    };

    _this.createTableTag = function(cellSize, margin) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var qrHtml = '';

      qrHtml += '<table data-estilo="';
      qrHtml += ' border-width: 0px; border-style: none;';
      qrHtml += ' border-collapse: collapse;';
      qrHtml += ' padding: 0px; margin: ' + margin + 'px;';
      qrHtml += '">';
      qrHtml += '<tbody>';

      for (var r = 0; r < _this.getModuleCount(); r += 1) {

        qrHtml += '<tr>';

        for (var c = 0; c < _this.getModuleCount(); c += 1) {
          qrHtml += '<td data-estilo="';
          qrHtml += ' border-width: 0px; border-style: none;';
          qrHtml += ' border-collapse: collapse;';
          qrHtml += ' padding: 0px; margin: 0px;';
          qrHtml += ' width: ' + cellSize + 'px;';
          qrHtml += ' height: ' + cellSize + 'px;';
          qrHtml += ' background-color: ';
          qrHtml += _this.isDark(r, c)? '#000000' : '#ffffff';
          qrHtml += ';';
          qrHtml += '"/>';
        }

        qrHtml += '</tr>';
      }

      qrHtml += '</tbody>';
      qrHtml += '</table>';

      return qrHtml;
    };

    _this.createSvgTag = function(cellSize, margin, alt, title) {

      var opts = {};
      if (typeof arguments[0] == 'object') {
        // Called by options.
        opts = arguments[0];
        // overwrite cellSize and margin.
        cellSize = opts.cellSize;
        margin = opts.margin;
        alt = opts.alt;
        title = opts.title;
      }

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      // Compose alt property surrogate
      alt = (typeof alt === 'string') ? {text: alt} : alt || {};
      alt.text = alt.text || null;
      alt.id = (alt.text) ? alt.id || 'qrcode-description' : null;

      // Compose title property surrogate
      title = (typeof title === 'string') ? {text: title} : title || {};
      title.text = title.text || null;
      title.id = (title.text) ? title.id || 'qrcode-title' : null;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var c, mc, r, mr, qrSvg='', rect;

      rect = 'l' + cellSize + ',0 0,' + cellSize +
        ' -' + cellSize + ',0 0,-' + cellSize + 'z ';

      qrSvg += '<svg version="1.1" xmlns="http://www.w3.org/2000/svg"';
      qrSvg += !opts.scalable ? ' width="' + size + 'px" height="' + size + 'px"' : '';
      qrSvg += ' viewBox="0 0 ' + size + ' ' + size + '" ';
      qrSvg += ' preserveAspectRatio="xMinYMin meet"';
      qrSvg += (title.text || alt.text) ? ' role="img" aria-labelledby="' +
          escapeXml([title.id, alt.id].join(' ').trim() ) + '"' : '';
      qrSvg += '>';
      qrSvg += (title.text) ? '<title id="' + escapeXml(title.id) + '">' +
          escapeXml(title.text) + '</title>' : '';
      qrSvg += (alt.text) ? '<description id="' + escapeXml(alt.id) + '">' +
          escapeXml(alt.text) + '</description>' : '';
      qrSvg += '<rect width="100%" height="100%" fill="white" cx="0" cy="0"/>';
      qrSvg += '<path d="';

      for (r = 0; r < _this.getModuleCount(); r += 1) {
        mr = r * cellSize + margin;
        for (c = 0; c < _this.getModuleCount(); c += 1) {
          if (_this.isDark(r, c) ) {
            mc = c*cellSize+margin;
            qrSvg += 'M' + mc + ',' + mr + rect;
          }
        }
      }

      qrSvg += '" stroke="transparent" fill="black"/>';
      qrSvg += '</svg>';

      return qrSvg;
    };

    _this.createDataURL = function(cellSize, margin) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      return createDataURL(size, size, function(x, y) {
        if (min <= x && x < max && min <= y && y < max) {
          var c = Math.floor( (x - min) / cellSize);
          var r = Math.floor( (y - min) / cellSize);
          return _this.isDark(r, c)? 0 : 1;
        } else {
          return 1;
        }
      } );
    };

    _this.createImgTag = function(cellSize, margin, alt) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;

      var img = '';
      img += '<img';
      img += '\u0020src="';
      img += _this.createDataURL(cellSize, margin);
      img += '"';
      img += '\u0020width="';
      img += size;
      img += '"';
      img += '\u0020height="';
      img += size;
      img += '"';
      if (alt) {
        img += '\u0020alt="';
        img += escapeXml(alt);
        img += '"';
      }
      img += '/>';

      return img;
    };

    var escapeXml = function(s) {
      var escaped = '';
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charAt(i);
        switch(c) {
        case '<': escaped += '&lt;'; break;
        case '>': escaped += '&gt;'; break;
        case '&': escaped += '&amp;'; break;
        case '"': escaped += '&quot;'; break;
        default : escaped += c; break;
        }
      }
      return escaped;
    };

    var _createHalfASCII = function(margin) {
      var cellSize = 1;
      margin = (typeof margin == 'undefined')? cellSize * 2 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      var y, x, r1, r2, p;

      var blocks = {
        '██': '█',
        '█ ': '▀',
        ' █': '▄',
        '  ': ' '
      };

      var blocksLastLineNoMargin = {
        '██': '▀',
        '█ ': '▀',
        ' █': ' ',
        '  ': ' '
      };

      var ascii = '';
      for (y = 0; y < size; y += 2) {
        r1 = Math.floor((y - min) / cellSize);
        r2 = Math.floor((y + 1 - min) / cellSize);
        for (x = 0; x < size; x += 1) {
          p = '█';

          if (min <= x && x < max && min <= y && y < max && _this.isDark(r1, Math.floor((x - min) / cellSize))) {
            p = ' ';
          }

          if (min <= x && x < max && min <= y+1 && y+1 < max && _this.isDark(r2, Math.floor((x - min) / cellSize))) {
            p += ' ';
          }
          else {
            p += '█';
          }

          // Output 2 characters per pixel, to create full square. 1 character per pixels gives only half width of square.
          ascii += (margin < 1 && y+1 >= max) ? blocksLastLineNoMargin[p] : blocks[p];
        }

        ascii += '\n';
      }

      if (size % 2 && margin > 0) {
        return ascii.substring(0, ascii.length - size - 1) + Array(size+1).join('▀');
      }

      return ascii.substring(0, ascii.length-1);
    };

    _this.createASCII = function(cellSize, margin) {
      cellSize = cellSize || 1;

      if (cellSize < 2) {
        return _createHalfASCII(margin);
      }

      cellSize -= 1;
      margin = (typeof margin == 'undefined')? cellSize * 2 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      var y, x, r, p;

      var white = Array(cellSize+1).join('██');
      var black = Array(cellSize+1).join('  ');

      var ascii = '';
      var line = '';
      for (y = 0; y < size; y += 1) {
        r = Math.floor( (y - min) / cellSize);
        line = '';
        for (x = 0; x < size; x += 1) {
          p = 1;

          if (min <= x && x < max && min <= y && y < max && _this.isDark(r, Math.floor((x - min) / cellSize))) {
            p = 0;
          }

          // Output 2 characters per pixel, to create full square. 1 character per pixels gives only half width of square.
          line += p ? white : black;
        }

        for (r = 0; r < cellSize; r += 1) {
          ascii += line + '\n';
        }
      }

      return ascii.substring(0, ascii.length-1);
    };

    _this.renderTo2dContext = function(context, cellSize) {
      cellSize = cellSize || 2;
      var length = _this.getModuleCount();
      for (var row = 0; row < length; row++) {
        for (var col = 0; col < length; col++) {
          context.fillStyle = _this.isDark(row, col) ? 'black' : 'white';
          context.fillRect(row * cellSize, col * cellSize, cellSize, cellSize);
        }
      }
    }

    return _this;
  };

  //---------------------------------------------------------------------
  // qrcode.stringToBytes
  //---------------------------------------------------------------------

  qrcode.stringToBytesFuncs = {
    'default' : function(s) {
      var bytes = [];
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charCodeAt(i);
        bytes.push(c & 0xff);
      }
      return bytes;
    }
  };

  qrcode.stringToBytes = qrcode.stringToBytesFuncs['default'];

  //---------------------------------------------------------------------
  // qrcode.createStringToBytes
  //---------------------------------------------------------------------

  /**
   * @param unicodeData base64 string of byte array.
   * [16bit Unicode],[16bit Bytes], ...
   * @param numChars
   */
  qrcode.createStringToBytes = function(unicodeData, numChars) {

    // create conversion map.

    var unicodeMap = function() {

      var bin = base64DecodeInputStream(unicodeData);
      var read = function() {
        var b = bin.read();
        if (b == -1) throw 'eof';
        return b;
      };

      var count = 0;
      var unicodeMap = {};
      while (true) {
        var b0 = bin.read();
        if (b0 == -1) break;
        var b1 = read();
        var b2 = read();
        var b3 = read();
        var k = String.fromCharCode( (b0 << 8) | b1);
        var v = (b2 << 8) | b3;
        unicodeMap[k] = v;
        count += 1;
      }
      if (count != numChars) {
        throw count + ' != ' + numChars;
      }

      return unicodeMap;
    }();

    var unknownChar = '?'.charCodeAt(0);

    return function(s) {
      var bytes = [];
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charCodeAt(i);
        if (c < 128) {
          bytes.push(c);
        } else {
          var b = unicodeMap[s.charAt(i)];
          if (typeof b == 'number') {
            if ( (b & 0xff) == b) {
              // 1byte
              bytes.push(b);
            } else {
              // 2bytes
              bytes.push(b >>> 8);
              bytes.push(b & 0xff);
            }
          } else {
            bytes.push(unknownChar);
          }
        }
      }
      return bytes;
    };
  };

  //---------------------------------------------------------------------
  // QRMode
  //---------------------------------------------------------------------

  var QRMode = {
    MODE_NUMBER :    1 << 0,
    MODE_ALPHA_NUM : 1 << 1,
    MODE_8BIT_BYTE : 1 << 2,
    MODE_KANJI :     1 << 3
  };

  //---------------------------------------------------------------------
  // QRErrorCorrectionLevel
  //---------------------------------------------------------------------

  var QRErrorCorrectionLevel = {
    L : 1,
    M : 0,
    Q : 3,
    H : 2
  };

  //---------------------------------------------------------------------
  // QRMaskPattern
  //---------------------------------------------------------------------

  var QRMaskPattern = {
    PATTERN000 : 0,
    PATTERN001 : 1,
    PATTERN010 : 2,
    PATTERN011 : 3,
    PATTERN100 : 4,
    PATTERN101 : 5,
    PATTERN110 : 6,
    PATTERN111 : 7
  };

  //---------------------------------------------------------------------
  // QRUtil
  //---------------------------------------------------------------------

  var QRUtil = function() {

    var PATTERN_POSITION_TABLE = [
      [],
      [6, 18],
      [6, 22],
      [6, 26],
      [6, 30],
      [6, 34],
      [6, 22, 38],
      [6, 24, 42],
      [6, 26, 46],
      [6, 28, 50],
      [6, 30, 54],
      [6, 32, 58],
      [6, 34, 62],
      [6, 26, 46, 66],
      [6, 26, 48, 70],
      [6, 26, 50, 74],
      [6, 30, 54, 78],
      [6, 30, 56, 82],
      [6, 30, 58, 86],
      [6, 34, 62, 90],
      [6, 28, 50, 72, 94],
      [6, 26, 50, 74, 98],
      [6, 30, 54, 78, 102],
      [6, 28, 54, 80, 106],
      [6, 32, 58, 84, 110],
      [6, 30, 58, 86, 114],
      [6, 34, 62, 90, 118],
      [6, 26, 50, 74, 98, 122],
      [6, 30, 54, 78, 102, 126],
      [6, 26, 52, 78, 104, 130],
      [6, 30, 56, 82, 108, 134],
      [6, 34, 60, 86, 112, 138],
      [6, 30, 58, 86, 114, 142],
      [6, 34, 62, 90, 118, 146],
      [6, 30, 54, 78, 102, 126, 150],
      [6, 24, 50, 76, 102, 128, 154],
      [6, 28, 54, 80, 106, 132, 158],
      [6, 32, 58, 84, 110, 136, 162],
      [6, 26, 54, 82, 110, 138, 166],
      [6, 30, 58, 86, 114, 142, 170]
    ];
    var G15 = (1 << 10) | (1 << 8) | (1 << 5) | (1 << 4) | (1 << 2) | (1 << 1) | (1 << 0);
    var G18 = (1 << 12) | (1 << 11) | (1 << 10) | (1 << 9) | (1 << 8) | (1 << 5) | (1 << 2) | (1 << 0);
    var G15_MASK = (1 << 14) | (1 << 12) | (1 << 10) | (1 << 4) | (1 << 1);

    var _this = {};

    var getBCHDigit = function(data) {
      var digit = 0;
      while (data != 0) {
        digit += 1;
        data >>>= 1;
      }
      return digit;
    };

    _this.getBCHTypeInfo = function(data) {
      var d = data << 10;
      while (getBCHDigit(d) - getBCHDigit(G15) >= 0) {
        d ^= (G15 << (getBCHDigit(d) - getBCHDigit(G15) ) );
      }
      return ( (data << 10) | d) ^ G15_MASK;
    };

    _this.getBCHTypeNumber = function(data) {
      var d = data << 12;
      while (getBCHDigit(d) - getBCHDigit(G18) >= 0) {
        d ^= (G18 << (getBCHDigit(d) - getBCHDigit(G18) ) );
      }
      return (data << 12) | d;
    };

    _this.getPatternPosition = function(typeNumber) {
      return PATTERN_POSITION_TABLE[typeNumber - 1];
    };

    _this.getMaskFunction = function(maskPattern) {

      switch (maskPattern) {

      case QRMaskPattern.PATTERN000 :
        return function(i, j) { return (i + j) % 2 == 0; };
      case QRMaskPattern.PATTERN001 :
        return function(i, j) { return i % 2 == 0; };
      case QRMaskPattern.PATTERN010 :
        return function(i, j) { return j % 3 == 0; };
      case QRMaskPattern.PATTERN011 :
        return function(i, j) { return (i + j) % 3 == 0; };
      case QRMaskPattern.PATTERN100 :
        return function(i, j) { return (Math.floor(i / 2) + Math.floor(j / 3) ) % 2 == 0; };
      case QRMaskPattern.PATTERN101 :
        return function(i, j) { return (i * j) % 2 + (i * j) % 3 == 0; };
      case QRMaskPattern.PATTERN110 :
        return function(i, j) { return ( (i * j) % 2 + (i * j) % 3) % 2 == 0; };
      case QRMaskPattern.PATTERN111 :
        return function(i, j) { return ( (i * j) % 3 + (i + j) % 2) % 2 == 0; };

      default :
        throw 'bad maskPattern:' + maskPattern;
      }
    };

    _this.getErrorCorrectPolynomial = function(errorCorrectLength) {
      var a = qrPolynomial([1], 0);
      for (var i = 0; i < errorCorrectLength; i += 1) {
        a = a.multiply(qrPolynomial([1, QRMath.gexp(i)], 0) );
      }
      return a;
    };

    _this.getLengthInBits = function(mode, type) {

      if (1 <= type && type < 10) {

        // 1 - 9

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 10;
        case QRMode.MODE_ALPHA_NUM : return 9;
        case QRMode.MODE_8BIT_BYTE : return 8;
        case QRMode.MODE_KANJI     : return 8;
        default :
          throw 'mode:' + mode;
        }

      } else if (type < 27) {

        // 10 - 26

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 12;
        case QRMode.MODE_ALPHA_NUM : return 11;
        case QRMode.MODE_8BIT_BYTE : return 16;
        case QRMode.MODE_KANJI     : return 10;
        default :
          throw 'mode:' + mode;
        }

      } else if (type < 41) {

        // 27 - 40

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 14;
        case QRMode.MODE_ALPHA_NUM : return 13;
        case QRMode.MODE_8BIT_BYTE : return 16;
        case QRMode.MODE_KANJI     : return 12;
        default :
          throw 'mode:' + mode;
        }

      } else {
        throw 'type:' + type;
      }
    };

    _this.getLostPoint = function(qrcode) {

      var moduleCount = qrcode.getModuleCount();

      var lostPoint = 0;

      // LEVEL1

      for (var row = 0; row < moduleCount; row += 1) {
        for (var col = 0; col < moduleCount; col += 1) {

          var sameCount = 0;
          var dark = qrcode.isDark(row, col);

          for (var r = -1; r <= 1; r += 1) {

            if (row + r < 0 || moduleCount <= row + r) {
              continue;
            }

            for (var c = -1; c <= 1; c += 1) {

              if (col + c < 0 || moduleCount <= col + c) {
                continue;
              }

              if (r == 0 && c == 0) {
                continue;
              }

              if (dark == qrcode.isDark(row + r, col + c) ) {
                sameCount += 1;
              }
            }
          }

          if (sameCount > 5) {
            lostPoint += (3 + sameCount - 5);
          }
        }
      };

      // LEVEL2

      for (var row = 0; row < moduleCount - 1; row += 1) {
        for (var col = 0; col < moduleCount - 1; col += 1) {
          var count = 0;
          if (qrcode.isDark(row, col) ) count += 1;
          if (qrcode.isDark(row + 1, col) ) count += 1;
          if (qrcode.isDark(row, col + 1) ) count += 1;
          if (qrcode.isDark(row + 1, col + 1) ) count += 1;
          if (count == 0 || count == 4) {
            lostPoint += 3;
          }
        }
      }

      // LEVEL3

      for (var row = 0; row < moduleCount; row += 1) {
        for (var col = 0; col < moduleCount - 6; col += 1) {
          if (qrcode.isDark(row, col)
              && !qrcode.isDark(row, col + 1)
              &&  qrcode.isDark(row, col + 2)
              &&  qrcode.isDark(row, col + 3)
              &&  qrcode.isDark(row, col + 4)
              && !qrcode.isDark(row, col + 5)
              &&  qrcode.isDark(row, col + 6) ) {
            lostPoint += 40;
          }
        }
      }

      for (var col = 0; col < moduleCount; col += 1) {
        for (var row = 0; row < moduleCount - 6; row += 1) {
          if (qrcode.isDark(row, col)
              && !qrcode.isDark(row + 1, col)
              &&  qrcode.isDark(row + 2, col)
              &&  qrcode.isDark(row + 3, col)
              &&  qrcode.isDark(row + 4, col)
              && !qrcode.isDark(row + 5, col)
              &&  qrcode.isDark(row + 6, col) ) {
            lostPoint += 40;
          }
        }
      }

      // LEVEL4

      var darkCount = 0;

      for (var col = 0; col < moduleCount; col += 1) {
        for (var row = 0; row < moduleCount; row += 1) {
          if (qrcode.isDark(row, col) ) {
            darkCount += 1;
          }
        }
      }

      var ratio = Math.abs(100 * darkCount / moduleCount / moduleCount - 50) / 5;
      lostPoint += ratio * 10;

      return lostPoint;
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // QRMath
  //---------------------------------------------------------------------

  var QRMath = function() {

    var EXP_TABLE = new Array(256);
    var LOG_TABLE = new Array(256);

    // initialize tables
    for (var i = 0; i < 8; i += 1) {
      EXP_TABLE[i] = 1 << i;
    }
    for (var i = 8; i < 256; i += 1) {
      EXP_TABLE[i] = EXP_TABLE[i - 4]
        ^ EXP_TABLE[i - 5]
        ^ EXP_TABLE[i - 6]
        ^ EXP_TABLE[i - 8];
    }
    for (var i = 0; i < 255; i += 1) {
      LOG_TABLE[EXP_TABLE[i] ] = i;
    }

    var _this = {};

    _this.glog = function(n) {

      if (n < 1) {
        throw 'glog(' + n + ')';
      }

      return LOG_TABLE[n];
    };

    _this.gexp = function(n) {

      while (n < 0) {
        n += 255;
      }

      while (n >= 256) {
        n -= 255;
      }

      return EXP_TABLE[n];
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // qrPolynomial
  //---------------------------------------------------------------------

  function qrPolynomial(num, shift) {

    if (typeof num.length == 'undefined') {
      throw num.length + '/' + shift;
    }

    var _num = function() {
      var offset = 0;
      while (offset < num.length && num[offset] == 0) {
        offset += 1;
      }
      var _num = new Array(num.length - offset + shift);
      for (var i = 0; i < num.length - offset; i += 1) {
        _num[i] = num[i + offset];
      }
      return _num;
    }();

    var _this = {};

    _this.getAt = function(index) {
      return _num[index];
    };

    _this.getLength = function() {
      return _num.length;
    };

    _this.multiply = function(e) {

      var num = new Array(_this.getLength() + e.getLength() - 1);

      for (var i = 0; i < _this.getLength(); i += 1) {
        for (var j = 0; j < e.getLength(); j += 1) {
          num[i + j] ^= QRMath.gexp(QRMath.glog(_this.getAt(i) ) + QRMath.glog(e.getAt(j) ) );
        }
      }

      return qrPolynomial(num, 0);
    };

    _this.mod = function(e) {

      if (_this.getLength() - e.getLength() < 0) {
        return _this;
      }

      var ratio = QRMath.glog(_this.getAt(0) ) - QRMath.glog(e.getAt(0) );

      var num = new Array(_this.getLength() );
      for (var i = 0; i < _this.getLength(); i += 1) {
        num[i] = _this.getAt(i);
      }

      for (var i = 0; i < e.getLength(); i += 1) {
        num[i] ^= QRMath.gexp(QRMath.glog(e.getAt(i) ) + ratio);
      }

      // recursive call
      return qrPolynomial(num, 0).mod(e);
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // QRRSBlock
  //---------------------------------------------------------------------

  var QRRSBlock = function() {

    var RS_BLOCK_TABLE = [

      // L
      // M
      // Q
      // H

      // 1
      [1, 26, 19],
      [1, 26, 16],
      [1, 26, 13],
      [1, 26, 9],

      // 2
      [1, 44, 34],
      [1, 44, 28],
      [1, 44, 22],
      [1, 44, 16],

      // 3
      [1, 70, 55],
      [1, 70, 44],
      [2, 35, 17],
      [2, 35, 13],

      // 4
      [1, 100, 80],
      [2, 50, 32],
      [2, 50, 24],
      [4, 25, 9],

      // 5
      [1, 134, 108],
      [2, 67, 43],
      [2, 33, 15, 2, 34, 16],
      [2, 33, 11, 2, 34, 12],

      // 6
      [2, 86, 68],
      [4, 43, 27],
      [4, 43, 19],
      [4, 43, 15],

      // 7
      [2, 98, 78],
      [4, 49, 31],
      [2, 32, 14, 4, 33, 15],
      [4, 39, 13, 1, 40, 14],

      // 8
      [2, 121, 97],
      [2, 60, 38, 2, 61, 39],
      [4, 40, 18, 2, 41, 19],
      [4, 40, 14, 2, 41, 15],

      // 9
      [2, 146, 116],
      [3, 58, 36, 2, 59, 37],
      [4, 36, 16, 4, 37, 17],
      [4, 36, 12, 4, 37, 13],

      // 10
      [2, 86, 68, 2, 87, 69],
      [4, 69, 43, 1, 70, 44],
      [6, 43, 19, 2, 44, 20],
      [6, 43, 15, 2, 44, 16],

      // 11
      [4, 101, 81],
      [1, 80, 50, 4, 81, 51],
      [4, 50, 22, 4, 51, 23],
      [3, 36, 12, 8, 37, 13],

      // 12
      [2, 116, 92, 2, 117, 93],
      [6, 58, 36, 2, 59, 37],
      [4, 46, 20, 6, 47, 21],
      [7, 42, 14, 4, 43, 15],

      // 13
      [4, 133, 107],
      [8, 59, 37, 1, 60, 38],
      [8, 44, 20, 4, 45, 21],
      [12, 33, 11, 4, 34, 12],

      // 14
      [3, 145, 115, 1, 146, 116],
      [4, 64, 40, 5, 65, 41],
      [11, 36, 16, 5, 37, 17],
      [11, 36, 12, 5, 37, 13],

      // 15
      [5, 109, 87, 1, 110, 88],
      [5, 65, 41, 5, 66, 42],
      [5, 54, 24, 7, 55, 25],
      [11, 36, 12, 7, 37, 13],

      // 16
      [5, 122, 98, 1, 123, 99],
      [7, 73, 45, 3, 74, 46],
      [15, 43, 19, 2, 44, 20],
      [3, 45, 15, 13, 46, 16],

      // 17
      [1, 135, 107, 5, 136, 108],
      [10, 74, 46, 1, 75, 47],
      [1, 50, 22, 15, 51, 23],
      [2, 42, 14, 17, 43, 15],

      // 18
      [5, 150, 120, 1, 151, 121],
      [9, 69, 43, 4, 70, 44],
      [17, 50, 22, 1, 51, 23],
      [2, 42, 14, 19, 43, 15],

      // 19
      [3, 141, 113, 4, 142, 114],
      [3, 70, 44, 11, 71, 45],
      [17, 47, 21, 4, 48, 22],
      [9, 39, 13, 16, 40, 14],

      // 20
      [3, 135, 107, 5, 136, 108],
      [3, 67, 41, 13, 68, 42],
      [15, 54, 24, 5, 55, 25],
      [15, 43, 15, 10, 44, 16],

      // 21
      [4, 144, 116, 4, 145, 117],
      [17, 68, 42],
      [17, 50, 22, 6, 51, 23],
      [19, 46, 16, 6, 47, 17],

      // 22
      [2, 139, 111, 7, 140, 112],
      [17, 74, 46],
      [7, 54, 24, 16, 55, 25],
      [34, 37, 13],

      // 23
      [4, 151, 121, 5, 152, 122],
      [4, 75, 47, 14, 76, 48],
      [11, 54, 24, 14, 55, 25],
      [16, 45, 15, 14, 46, 16],

      // 24
      [6, 147, 117, 4, 148, 118],
      [6, 73, 45, 14, 74, 46],
      [11, 54, 24, 16, 55, 25],
      [30, 46, 16, 2, 47, 17],

      // 25
      [8, 132, 106, 4, 133, 107],
      [8, 75, 47, 13, 76, 48],
      [7, 54, 24, 22, 55, 25],
      [22, 45, 15, 13, 46, 16],

      // 26
      [10, 142, 114, 2, 143, 115],
      [19, 74, 46, 4, 75, 47],
      [28, 50, 22, 6, 51, 23],
      [33, 46, 16, 4, 47, 17],

      // 27
      [8, 152, 122, 4, 153, 123],
      [22, 73, 45, 3, 74, 46],
      [8, 53, 23, 26, 54, 24],
      [12, 45, 15, 28, 46, 16],

      // 28
      [3, 147, 117, 10, 148, 118],
      [3, 73, 45, 23, 74, 46],
      [4, 54, 24, 31, 55, 25],
      [11, 45, 15, 31, 46, 16],

      // 29
      [7, 146, 116, 7, 147, 117],
      [21, 73, 45, 7, 74, 46],
      [1, 53, 23, 37, 54, 24],
      [19, 45, 15, 26, 46, 16],

      // 30
      [5, 145, 115, 10, 146, 116],
      [19, 75, 47, 10, 76, 48],
      [15, 54, 24, 25, 55, 25],
      [23, 45, 15, 25, 46, 16],

      // 31
      [13, 145, 115, 3, 146, 116],
      [2, 74, 46, 29, 75, 47],
      [42, 54, 24, 1, 55, 25],
      [23, 45, 15, 28, 46, 16],

      // 32
      [17, 145, 115],
      [10, 74, 46, 23, 75, 47],
      [10, 54, 24, 35, 55, 25],
      [19, 45, 15, 35, 46, 16],

      // 33
      [17, 145, 115, 1, 146, 116],
      [14, 74, 46, 21, 75, 47],
      [29, 54, 24, 19, 55, 25],
      [11, 45, 15, 46, 46, 16],

      // 34
      [13, 145, 115, 6, 146, 116],
      [14, 74, 46, 23, 75, 47],
      [44, 54, 24, 7, 55, 25],
      [59, 46, 16, 1, 47, 17],

      // 35
      [12, 151, 121, 7, 152, 122],
      [12, 75, 47, 26, 76, 48],
      [39, 54, 24, 14, 55, 25],
      [22, 45, 15, 41, 46, 16],

      // 36
      [6, 151, 121, 14, 152, 122],
      [6, 75, 47, 34, 76, 48],
      [46, 54, 24, 10, 55, 25],
      [2, 45, 15, 64, 46, 16],

      // 37
      [17, 152, 122, 4, 153, 123],
      [29, 74, 46, 14, 75, 47],
      [49, 54, 24, 10, 55, 25],
      [24, 45, 15, 46, 46, 16],

      // 38
      [4, 152, 122, 18, 153, 123],
      [13, 74, 46, 32, 75, 47],
      [48, 54, 24, 14, 55, 25],
      [42, 45, 15, 32, 46, 16],

      // 39
      [20, 147, 117, 4, 148, 118],
      [40, 75, 47, 7, 76, 48],
      [43, 54, 24, 22, 55, 25],
      [10, 45, 15, 67, 46, 16],

      // 40
      [19, 148, 118, 6, 149, 119],
      [18, 75, 47, 31, 76, 48],
      [34, 54, 24, 34, 55, 25],
      [20, 45, 15, 61, 46, 16]
    ];

    var qrRSBlock = function(totalCount, dataCount) {
      var _this = {};
      _this.totalCount = totalCount;
      _this.dataCount = dataCount;
      return _this;
    };

    var _this = {};

    var getRsBlockTable = function(typeNumber, errorCorrectionLevel) {

      switch(errorCorrectionLevel) {
      case QRErrorCorrectionLevel.L :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 0];
      case QRErrorCorrectionLevel.M :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 1];
      case QRErrorCorrectionLevel.Q :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 2];
      case QRErrorCorrectionLevel.H :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 3];
      default :
        return undefined;
      }
    };

    _this.getRSBlocks = function(typeNumber, errorCorrectionLevel) {

      var rsBlock = getRsBlockTable(typeNumber, errorCorrectionLevel);

      if (typeof rsBlock == 'undefined') {
        throw 'bad rs block @ typeNumber:' + typeNumber +
            '/errorCorrectionLevel:' + errorCorrectionLevel;
      }

      var length = rsBlock.length / 3;

      var list = [];

      for (var i = 0; i < length; i += 1) {

        var count = rsBlock[i * 3 + 0];
        var totalCount = rsBlock[i * 3 + 1];
        var dataCount = rsBlock[i * 3 + 2];

        for (var j = 0; j < count; j += 1) {
          list.push(qrRSBlock(totalCount, dataCount) );
        }
      }

      return list;
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // qrBitBuffer
  //---------------------------------------------------------------------

  var qrBitBuffer = function() {

    var _buffer = [];
    var _length = 0;

    var _this = {};

    _this.getBuffer = function() {
      return _buffer;
    };

    _this.getAt = function(index) {
      var bufIndex = Math.floor(index / 8);
      return ( (_buffer[bufIndex] >>> (7 - index % 8) ) & 1) == 1;
    };

    _this.put = function(num, length) {
      for (var i = 0; i < length; i += 1) {
        _this.putBit( ( (num >>> (length - i - 1) ) & 1) == 1);
      }
    };

    _this.getLengthInBits = function() {
      return _length;
    };

    _this.putBit = function(bit) {

      var bufIndex = Math.floor(_length / 8);
      if (_buffer.length <= bufIndex) {
        _buffer.push(0);
      }

      if (bit) {
        _buffer[bufIndex] |= (0x80 >>> (_length % 8) );
      }

      _length += 1;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrNumber
  //---------------------------------------------------------------------

  var qrNumber = function(data) {

    var _mode = QRMode.MODE_NUMBER;
    var _data = data;

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _data.length;
    };

    _this.write = function(buffer) {

      var data = _data;

      var i = 0;

      while (i + 2 < data.length) {
        buffer.put(strToNum(data.substring(i, i + 3) ), 10);
        i += 3;
      }

      if (i < data.length) {
        if (data.length - i == 1) {
          buffer.put(strToNum(data.substring(i, i + 1) ), 4);
        } else if (data.length - i == 2) {
          buffer.put(strToNum(data.substring(i, i + 2) ), 7);
        }
      }
    };

    var strToNum = function(s) {
      var num = 0;
      for (var i = 0; i < s.length; i += 1) {
        num = num * 10 + chatToNum(s.charAt(i) );
      }
      return num;
    };

    var chatToNum = function(c) {
      if ('0' <= c && c <= '9') {
        return c.charCodeAt(0) - '0'.charCodeAt(0);
      }
      throw 'illegal char :' + c;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrAlphaNum
  //---------------------------------------------------------------------

  var qrAlphaNum = function(data) {

    var _mode = QRMode.MODE_ALPHA_NUM;
    var _data = data;

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _data.length;
    };

    _this.write = function(buffer) {

      var s = _data;

      var i = 0;

      while (i + 1 < s.length) {
        buffer.put(
          getCode(s.charAt(i) ) * 45 +
          getCode(s.charAt(i + 1) ), 11);
        i += 2;
      }

      if (i < s.length) {
        buffer.put(getCode(s.charAt(i) ), 6);
      }
    };

    var getCode = function(c) {

      if ('0' <= c && c <= '9') {
        return c.charCodeAt(0) - '0'.charCodeAt(0);
      } else if ('A' <= c && c <= 'Z') {
        return c.charCodeAt(0) - 'A'.charCodeAt(0) + 10;
      } else {
        switch (c) {
        case ' ' : return 36;
        case '$' : return 37;
        case '%' : return 38;
        case '*' : return 39;
        case '+' : return 40;
        case '-' : return 41;
        case '.' : return 42;
        case '/' : return 43;
        case ':' : return 44;
        default :
          throw 'illegal char :' + c;
        }
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qr8BitByte
  //---------------------------------------------------------------------

  var qr8BitByte = function(data) {

    var _mode = QRMode.MODE_8BIT_BYTE;
    var _data = data;
    var _bytes = qrcode.stringToBytes(data);

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _bytes.length;
    };

    _this.write = function(buffer) {
      for (var i = 0; i < _bytes.length; i += 1) {
        buffer.put(_bytes[i], 8);
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrKanji
  //---------------------------------------------------------------------

  var qrKanji = function(data) {

    var _mode = QRMode.MODE_KANJI;
    var _data = data;

    var stringToBytes = qrcode.stringToBytesFuncs['SJIS'];
    if (!stringToBytes) {
      throw 'sjis not supported.';
    }
    !function(c, code) {
      // self test for sjis support.
      var test = stringToBytes(c);
      if (test.length != 2 || ( (test[0] << 8) | test[1]) != code) {
        throw 'sjis not supported.';
      }
    }('\u53cb', 0x9746);

    var _bytes = stringToBytes(data);

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return ~~(_bytes.length / 2);
    };

    _this.write = function(buffer) {

      var data = _bytes;

      var i = 0;

      while (i + 1 < data.length) {

        var c = ( (0xff & data[i]) << 8) | (0xff & data[i + 1]);

        if (0x8140 <= c && c <= 0x9FFC) {
          c -= 0x8140;
        } else if (0xE040 <= c && c <= 0xEBBF) {
          c -= 0xC140;
        } else {
          throw 'illegal char at ' + (i + 1) + '/' + c;
        }

        c = ( (c >>> 8) & 0xff) * 0xC0 + (c & 0xff);

        buffer.put(c, 13);

        i += 2;
      }

      if (i < data.length) {
        throw 'illegal char at ' + (i + 1);
      }
    };

    return _this;
  };

  //=====================================================================
  // GIF Support etc.
  //

  //---------------------------------------------------------------------
  // byteArrayOutputStream
  //---------------------------------------------------------------------

  var byteArrayOutputStream = function() {

    var _bytes = [];

    var _this = {};

    _this.writeByte = function(b) {
      _bytes.push(b & 0xff);
    };

    _this.writeShort = function(i) {
      _this.writeByte(i);
      _this.writeByte(i >>> 8);
    };

    _this.writeBytes = function(b, off, len) {
      off = off || 0;
      len = len || b.length;
      for (var i = 0; i < len; i += 1) {
        _this.writeByte(b[i + off]);
      }
    };

    _this.writeString = function(s) {
      for (var i = 0; i < s.length; i += 1) {
        _this.writeByte(s.charCodeAt(i) );
      }
    };

    _this.toByteArray = function() {
      return _bytes;
    };

    _this.toString = function() {
      var s = '';
      s += '[';
      for (var i = 0; i < _bytes.length; i += 1) {
        if (i > 0) {
          s += ',';
        }
        s += _bytes[i];
      }
      s += ']';
      return s;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // base64EncodeOutputStream
  //---------------------------------------------------------------------

  var base64EncodeOutputStream = function() {

    var _buffer = 0;
    var _buflen = 0;
    var _length = 0;
    var _base64 = '';

    var _this = {};

    var writeEncoded = function(b) {
      _base64 += String.fromCharCode(encode(b & 0x3f) );
    };

    var encode = function(n) {
      if (n < 0) {
        // error.
      } else if (n < 26) {
        return 0x41 + n;
      } else if (n < 52) {
        return 0x61 + (n - 26);
      } else if (n < 62) {
        return 0x30 + (n - 52);
      } else if (n == 62) {
        return 0x2b;
      } else if (n == 63) {
        return 0x2f;
      }
      throw 'n:' + n;
    };

    _this.writeByte = function(n) {

      _buffer = (_buffer << 8) | (n & 0xff);
      _buflen += 8;
      _length += 1;

      while (_buflen >= 6) {
        writeEncoded(_buffer >>> (_buflen - 6) );
        _buflen -= 6;
      }
    };

    _this.flush = function() {

      if (_buflen > 0) {
        writeEncoded(_buffer << (6 - _buflen) );
        _buffer = 0;
        _buflen = 0;
      }

      if (_length % 3 != 0) {
        // padding
        var padlen = 3 - _length % 3;
        for (var i = 0; i < padlen; i += 1) {
          _base64 += '=';
        }
      }
    };

    _this.toString = function() {
      return _base64;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // base64DecodeInputStream
  //---------------------------------------------------------------------

  var base64DecodeInputStream = function(str) {

    var _str = str;
    var _pos = 0;
    var _buffer = 0;
    var _buflen = 0;

    var _this = {};

    _this.read = function() {

      while (_buflen < 8) {

        if (_pos >= _str.length) {
          if (_buflen == 0) {
            return -1;
          }
          throw 'unexpected end of file./' + _buflen;
        }

        var c = _str.charAt(_pos);
        _pos += 1;

        if (c == '=') {
          _buflen = 0;
          return -1;
        } else if (c.match(/^\s$/) ) {
          // ignore if whitespace.
          continue;
        }

        _buffer = (_buffer << 6) | decode(c.charCodeAt(0) );
        _buflen += 6;
      }

      var n = (_buffer >>> (_buflen - 8) ) & 0xff;
      _buflen -= 8;
      return n;
    };

    var decode = function(c) {
      if (0x41 <= c && c <= 0x5a) {
        return c - 0x41;
      } else if (0x61 <= c && c <= 0x7a) {
        return c - 0x61 + 26;
      } else if (0x30 <= c && c <= 0x39) {
        return c - 0x30 + 52;
      } else if (c == 0x2b) {
        return 62;
      } else if (c == 0x2f) {
        return 63;
      } else {
        throw 'c:' + c;
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // gifImage (B/W)
  //---------------------------------------------------------------------

  var gifImage = function(width, height) {

    var _width = width;
    var _height = height;
    var _data = new Array(width * height);

    var _this = {};

    _this.setPixel = function(x, y, pixel) {
      _data[y * _width + x] = pixel;
    };

    _this.write = function(out) {

      //---------------------------------
      // GIF Signature

      out.writeString('GIF87a');

      //---------------------------------
      // Screen Descriptor

      out.writeShort(_width);
      out.writeShort(_height);

      out.writeByte(0x80); // 2bit
      out.writeByte(0);
      out.writeByte(0);

      //---------------------------------
      // Global Color Map

      // black
      out.writeByte(0x00);
      out.writeByte(0x00);
      out.writeByte(0x00);

      // white
      out.writeByte(0xff);
      out.writeByte(0xff);
      out.writeByte(0xff);

      //---------------------------------
      // Image Descriptor

      out.writeString(',');
      out.writeShort(0);
      out.writeShort(0);
      out.writeShort(_width);
      out.writeShort(_height);
      out.writeByte(0);

      //---------------------------------
      // Local Color Map

      //---------------------------------
      // Raster Data

      var lzwMinCodeSize = 2;
      var raster = getLZWRaster(lzwMinCodeSize);

      out.writeByte(lzwMinCodeSize);

      var offset = 0;

      while (raster.length - offset > 255) {
        out.writeByte(255);
        out.writeBytes(raster, offset, 255);
        offset += 255;
      }

      out.writeByte(raster.length - offset);
      out.writeBytes(raster, offset, raster.length - offset);
      out.writeByte(0x00);

      //---------------------------------
      // GIF Terminator
      out.writeString(';');
    };

    var bitOutputStream = function(out) {

      var _out = out;
      var _bitLength = 0;
      var _bitBuffer = 0;

      var _this = {};

      _this.write = function(data, length) {

        if ( (data >>> length) != 0) {
          throw 'length over';
        }

        while (_bitLength + length >= 8) {
          _out.writeByte(0xff & ( (data << _bitLength) | _bitBuffer) );
          length -= (8 - _bitLength);
          data >>>= (8 - _bitLength);
          _bitBuffer = 0;
          _bitLength = 0;
        }

        _bitBuffer = (data << _bitLength) | _bitBuffer;
        _bitLength = _bitLength + length;
      };

      _this.flush = function() {
        if (_bitLength > 0) {
          _out.writeByte(_bitBuffer);
        }
      };

      return _this;
    };

    var getLZWRaster = function(lzwMinCodeSize) {

      var clearCode = 1 << lzwMinCodeSize;
      var endCode = (1 << lzwMinCodeSize) + 1;
      var bitLength = lzwMinCodeSize + 1;

      // Setup LZWTable
      var table = lzwTable();

      for (var i = 0; i < clearCode; i += 1) {
        table.add(String.fromCharCode(i) );
      }
      table.add(String.fromCharCode(clearCode) );
      table.add(String.fromCharCode(endCode) );

      var byteOut = byteArrayOutputStream();
      var bitOut = bitOutputStream(byteOut);

      // clear code
      bitOut.write(clearCode, bitLength);

      var dataIndex = 0;

      var s = String.fromCharCode(_data[dataIndex]);
      dataIndex += 1;

      while (dataIndex < _data.length) {

        var c = String.fromCharCode(_data[dataIndex]);
        dataIndex += 1;

        if (table.contains(s + c) ) {

          s = s + c;

        } else {

          bitOut.write(table.indexOf(s), bitLength);

          if (table.size() < 0xfff) {

            if (table.size() == (1 << bitLength) ) {
              bitLength += 1;
            }

            table.add(s + c);
          }

          s = c;
        }
      }

      bitOut.write(table.indexOf(s), bitLength);

      // end code
      bitOut.write(endCode, bitLength);

      bitOut.flush();

      return byteOut.toByteArray();
    };

    var lzwTable = function() {

      var _map = {};
      var _size = 0;

      var _this = {};

      _this.add = function(key) {
        if (_this.contains(key) ) {
          throw 'dup key:' + key;
        }
        _map[key] = _size;
        _size += 1;
      };

      _this.size = function() {
        return _size;
      };

      _this.indexOf = function(key) {
        return _map[key];
      };

      _this.contains = function(key) {
        return typeof _map[key] != 'undefined';
      };

      return _this;
    };

    return _this;
  };

  var createDataURL = function(width, height, getPixel) {
    var gif = gifImage(width, height);
    for (var y = 0; y < height; y += 1) {
      for (var x = 0; x < width; x += 1) {
        gif.setPixel(x, y, getPixel(x, y) );
      }
    }

    var b = byteArrayOutputStream();
    gif.write(b);

    var base64 = base64EncodeOutputStream();
    var bytes = b.toByteArray();
    for (var i = 0; i < bytes.length; i += 1) {
      base64.writeByte(bytes[i]);
    }
    base64.flush();

    return 'data:image/gif;base64,' + base64;
  };

  //---------------------------------------------------------------------
  // returns qrcode function.

  return qrcode;
}();

// multibyte support
!function() {

  qrcode.stringToBytesFuncs['UTF-8'] = function(s) {
    // http://stackoverflow.com/questions/18729405/how-to-convert-utf8-string-to-byte-array
    function toUTF8Array(str) {
      var utf8 = [];
      for (var i=0; i < str.length; i++) {
        var charcode = str.charCodeAt(i);
        if (charcode < 0x80) utf8.push(charcode);
        else if (charcode < 0x800) {
          utf8.push(0xc0 | (charcode >> 6),
              0x80 | (charcode & 0x3f));
        }
        else if (charcode < 0xd800 || charcode >= 0xe000) {
          utf8.push(0xe0 | (charcode >> 12),
              0x80 | ((charcode>>6) & 0x3f),
              0x80 | (charcode & 0x3f));
        }
        // surrogate pair
        else {
          i++;
          // UTF-16 encodes 0x10000-0x10FFFF by
          // subtracting 0x10000 and splitting the
          // 20 bits of 0x0-0xFFFFF into two halves
          charcode = 0x10000 + (((charcode & 0x3ff)<<10)
            | (str.charCodeAt(i) & 0x3ff));
          utf8.push(0xf0 | (charcode >>18),
              0x80 | ((charcode>>12) & 0x3f),
              0x80 | ((charcode>>6) & 0x3f),
              0x80 | (charcode & 0x3f));
        }
      }
      return utf8;
    }
    return toUTF8Array(s);
  };

}();


return qrcode;})();
function dibujarQR(cv,texto){
  try{var q=QR(0,"M");q.addData(texto);q.make();
    var n=q.getModuleCount(),m=4,t=n+2*m,px=Math.max(4,Math.floor(216/t)),g=cv.getContext("2d");
    cv.width=cv.height=t*px;g.fillStyle="#ffffff";g.fillRect(0,0,cv.width,cv.height);g.fillStyle="#000000";
    for(var r=0;r<n;r++)for(var c=0;c<n;c++)if(q.isDark(r,c))g.fillRect((c+m)*px,(r+m)*px,px,px);
    return true;}catch(e){cv.hidden=true;return false}
}
/* C-1: verificacion en dos pasos (TOTP). La clave secreta solo se muestra en pantalla durante el alta; nunca se guarda. */
function tras(j,u){
  var uid=(j.ChallengeParameters&&j.ChallengeParameters.USER_ID_FOR_SRP)||u;
  if(j.ChallengeName==="NEW_PASSWORD_REQUIRED")return nuevaClave(uid,j.Session);
  if(j.ChallengeName==="MFA_SETUP")return altaMfa(uid,j.Session);
  if(j.ChallengeName==="SOFTWARE_TOKEN_MFA")return codigoMfa(uid,j.Session);
  if(!j.AuthenticationResult)throw new Error("Desafio no soportado");
  guardarSesion(j.AuthenticationResult);entrar();
}
function sesionVencida(e){return /NotAuthorized|ExpiredCode|Session/.test((e&&e.tipo)||"")}
function altaMfa(usuario,sesion){
  return cognito("AssociateSoftwareToken",{Session:sesion}).then(function(a){
    var clave=a.SecretCode,ses=a.Session;
    cajaAcceso("Activa la verificación en dos pasos","Escanea el código con tu aplicación autenticadora (Google Authenticator, Microsoft Authenticator, 1Password…) y escribe el código de 6 dígitos que muestra.",
      '<form id="mf" class="lg-form"><canvas id="mq" role="img" aria-label="Código QR para tu aplicación autenticadora" data-estilo="display:block;margin:0 auto;max-width:100%;border-radius:8px"></canvas>'+
      '<p data-estilo="margin:0;font-size:13px;opacity:.8">¿No puedes escanear? Elige «Introducir clave» en la aplicación y escribe:</p><p id="mk" data-estilo="font-family:var(--mono,monospace);font-size:15px;letter-spacing:1px;overflow-wrap:anywhere;text-align:center;user-select:all;padding:10px;border:1px dashed currentColor;border-radius:8px;margin:0"></p>'+
      '<button type="button" class="lg-link" id="mc">Copiar clave</button>'+
      campo("m1","text","Código de 6 dígitos",IC.key,"one-time-code",'inputmode="numeric" pattern="[0-9]{6}" maxlength="6"')+
      '<p id="av" class="aviso" role="alert" hidden></p><button class="lg-go" type="submit" id="mb">Verificar y entrar</button>'+
      '<button type="button" class="lg-link" id="vl">Volver a iniciar sesión</button></form>');
    $("#mk").textContent=clave.replace(/(.{4})/g,"$1 ").trim();
    dibujarQR($("#mq"),"otpauth://totp/Lyft%20TI?secret="+encodeURIComponent(clave)+"&issuer=Lyft%20TI");
    $("#vl").addEventListener("click",viewLogin);
    $("#mc").addEventListener("click",function(){
      if(navigator.clipboard)navigator.clipboard.writeText(clave).then(function(){aviso("Clave copiada.",true)},function(){aviso("Cópiala manualmente.")});
    });
    $("#mf").addEventListener("submit",function(ev){
      ev.preventDefault();aviso("");var bt=$("#mb");bt.disabled=true;
      cognito("VerifySoftwareToken",{Session:ses,UserCode:$("#m1").value.trim(),FriendlyDeviceName:"Autenticador"})
      .then(function(v){return cognito("RespondToAuthChallenge",{ChallengeName:"MFA_SETUP",ClientId:CFG.clientId,Session:v.Session,ChallengeResponses:{USERNAME:usuario}})})
      .then(function(j){return tras(j,usuario)})
      .catch(function(e){bt.disabled=false;
        if(/CodeMismatch|EnableSoftwareTokenMFA/.test(e.tipo||""))aviso("El código no es correcto. Revisa que la hora del teléfono esté sincronizada.");
        else if(sesionVencida(e)){viewLogin();aviso("La sesión venció. Vuelve a iniciar sesión.")}
        else aviso("No se pudo verificar. Intenta de nuevo.")});
    });
  },function(){viewLogin();aviso("No se pudo iniciar la verificación en dos pasos. Intenta de nuevo.")});
}
function codigoMfa(usuario,sesion){
  cajaAcceso("Verificación en dos pasos","Escribe el código de 6 dígitos de tu aplicación autenticadora.",
    '<form id="tf" class="lg-form">'+campo("t1","text","Código de 6 dígitos",IC.key,"one-time-code",'inputmode="numeric" pattern="[0-9]{6}" maxlength="6"')+
    '<p id="av" class="aviso" role="alert" hidden></p><button class="lg-go" type="submit" id="tb">Entrar</button>'+
    '<button type="button" class="lg-link" id="vl">Volver a iniciar sesión</button></form>');
  $("#vl").addEventListener("click",viewLogin);
  $("#tf").addEventListener("submit",function(ev){
    ev.preventDefault();aviso("");var bt=$("#tb");bt.disabled=true;
    cognito("RespondToAuthChallenge",{ChallengeName:"SOFTWARE_TOKEN_MFA",ClientId:CFG.clientId,Session:sesion,ChallengeResponses:{USERNAME:usuario,SOFTWARE_TOKEN_MFA_CODE:$("#t1").value.trim()}})
    .then(function(j){return tras(j,usuario)})
    .catch(function(e){bt.disabled=false;
      if(/CodeMismatch/.test(e.tipo||""))aviso("El código no es correcto.");
      else if(sesionVencida(e)){viewLogin();aviso("La sesión venció o hubo demasiados intentos. Vuelve a iniciar sesión.")}
      else aviso("No se pudo verificar. Intenta de nuevo.")});
  });
}
function viewOlvido(){
  cajaAcceso("Recuperar acceso","Te enviamos un código al correo de tu cuenta.",
    '<form id="of" class="lg-form">'+campo("ou","text","Usuario o correo",IC.user,"username")+
    '<p id="av" class="aviso" role="alert" hidden></p><button class="lg-go" type="submit" id="ob">Enviar código</button>'+
    '<button type="button" class="lg-link" id="vl">Volver a iniciar sesión</button></form>');
  $("#vl").addEventListener("click",viewLogin);
  $("#of").addEventListener("submit",function(ev){
    ev.preventDefault();aviso("");var bt=$("#ob"),u=$("#ou").value.trim();bt.disabled=true;
    cognito("ForgotPassword",{ClientId:CFG.clientId,Username:u}).then(function(){codigo(u)},function(e){
      bt.disabled=false;aviso(/LimitExceeded|TooMany/.test(e.tipo||"")?"Demasiados intentos. Espera unos minutos.":"No se pudo enviar el código. Revisa el usuario o pide ayuda a un administrador.")});
  });
}
function codigo(usuario){
  cajaAcceso("Revisa tu correo","Escribe el código que te enviamos y elige una contraseña nueva.",
    '<form id="cf" class="lg-form">'+campo("cc","text","Código de 6 dígitos",IC.key,"one-time-code",'inputmode="numeric"')+campo("c1","password","Contraseña nueva",IC.lock,"new-password",'minlength="10"')+
    '<p id="av" class="aviso" role="alert" hidden></p><button class="lg-go" type="submit" id="cb">Cambiar contraseña</button>'+
    '<button type="button" class="lg-link" id="vl">Volver a iniciar sesión</button></form>');
  $("#vl").addEventListener("click",viewLogin);
  $("#cf").addEventListener("submit",function(ev){
    ev.preventDefault();aviso("");var bt=$("#cb");bt.disabled=true;
    cognito("ConfirmForgotPassword",{ClientId:CFG.clientId,Username:usuario,ConfirmationCode:$("#cc").value.trim(),Password:$("#c1").value}).then(function(){
      viewLogin();aviso("Contraseña actualizada. Ya puedes entrar.",true)
    },function(e){bt.disabled=false;
      aviso(/CodeMismatch|ExpiredCode/.test(e.tipo||"")?"El código no es correcto o ya venció.":/InvalidPassword/.test(e.tipo||"")?"La contraseña debe tener 10 caracteres o más, con mayúsculas, minúsculas y números.":"No se pudo cambiar la contraseña. Intenta de nuevo.")});
  });
}
function entrar(){document.body.classList.remove("sinsesion");location.hash="#panel";route()}

/* ---------- rutas ---------- */
/* Navegación: 5 entradas. Las rutas anteriores siguen funcionando (enlaces guardados, Slack, pruebas). */
var ALIAS={hallazgos:["revisar"],bandeja:["revisar","vista=decididos"],tratamiento:["seguimiento","tab=flujo"],
  transiciones:["seguimiento","tab=transiciones"],configuracion:["ajustes","tab=config"],usuarios:["ajustes","tab=usuarios"]};
var SUBNAV={seguimiento:[["flujo","Flujo, carga y plazos"],["transiciones","Transiciones de prioridad"]],
  ajustes:[["config","Fuentes y alertas"],["usuarios","Usuarios",function(){return esAdmin()}]]};
function hashParte(){var x=location.hash.replace("#","").split("?");return {h:x[0]||"panel",q:x[1]||""}}
function tabDe(q,def){var m=/(?:^|&)tab=([a-z]+)/.exec(q);return m?m[1]:def}
function pintaSubnav(h,tab){
  var sn=$("#subnav"),ops=(SUBNAV[h]||[]).filter(function(o){return !o[2]||o[2]()});
  if(!ops.length){sn.hidden=true;sn.innerHTML="";return}
  sn.hidden=false;sn.innerHTML=ops.map(function(o){return '<a href="#'+h+'?tab='+o[0]+'"'+(o[0]===tab?' aria-current="page"':'')+'>'+o[1]+'</a>'}).join("");
}
function route(){
  hideTip();ro.disconnect();aseCerrar();
  var hp=hashParte(),h=hp.h,q=hp.q;
  if(ALIAS[h]){var al=ALIAS[h];h=al[0];if(al[1]&&q.indexOf(al[1].split("=")[0]+"=")<0)q=al[1]+(q?"&"+q:"")}
  if(!CFG&&!DEMO){document.body.classList.remove("sinsesion");
    main.innerHTML='<div class="top"><div><h1>Sin configuración</h1><p>No se encontró <code>config.js</code> con <code>window.LTI_CONFIG</code>. Para usar datos de ejemplo añade <code>?demo</code> a la URL.</p></div></div>';return}
  ["panel","revisar","seg","rep","ajustes"].forEach(function(k){var a=$("#nav-"+k);if(a)a.removeAttribute("aria-current")});
  if(!DEMO&&(!AUTH||!AUTH.id)){pintaUsuario();pintaSubnav("",null);return viewLogin()}
  document.body.classList.remove("sinsesion");pintaUsuario();
  var marca={revisar:"revisar",seguimiento:"seg",reporte:"rep",ajustes:"ajustes"}[h]||"panel";$("#nav-"+marca).setAttribute("aria-current","page");
  if(h!=="panel")editando=false;
  if(h==="revisar"){pintaSubnav("",null);RUTA_Q=q;viewHallazgos()}
  else if(h==="seguimiento"){var t=tabDe(q,"flujo");pintaSubnav(h,t);if(t==="transiciones")viewTransiciones();else viewTratamiento()}
  else if(h==="ajustes"){var u=tabDe(q,"config");if(u==="usuarios"&&!esAdmin())u="config";pintaSubnav(h,u);if(u==="usuarios")viewUsuarios();else viewConfig()}
  else if(h==="reporte"){pintaSubnav("",null);viewReporte()}
  else{pintaSubnav("",null);viewPanel()}
}
var RUTA_Q="";
window.addEventListener("hashchange",route);route();
setInterval(function(){if(!editando&&!document.hidden&&$("#grid")){cache={};viewPanel()}},300000);
})();

