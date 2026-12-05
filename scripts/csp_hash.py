"""Comprueba la CSP del panel (F-4). Uso: python3 scripts/csp_hash.py frontend/index.html

1) index.html no tiene scripts, bloques <style> ni atributos style en linea, y app.js no arma atributos style
   (la CSP no permite 'unsafe-inline': los estilos por elemento van en data-estilo).
2) La CSP de la <meta> es la misma que CloudFront envia como cabecera (infra/plantilla-aws.yaml), salvo
   frame-ancestors, que solo vale en cabecera.
"""
import os, re, sys
from html.parser import HTMLParser


class _Revisor(HTMLParser):
    """Recorre el HTML con el parser de la biblioteca estandar (no con expresiones regulares)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.problemas, self.csp, self._script = [], None, False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            if not a.get("src"):
                self.problemas.append("script en linea")
            self._script = True
        if tag == "style":
            self.problemas.append("bloque <style> en linea")
        if "style" in a:
            self.problemas.append(f"atributo style en <{tag}>")
        if any(k.startswith("on") for k in a):
            self.problemas.append(f"manejador de evento en linea en <{tag}>")
        if tag == "meta" and (a.get("http-equiv") or "").lower() == "content-security-policy":
            self.csp = a.get("content", "")

    def handle_endtag(self, tag):
        if tag == "script":
            self._script = False


def directivas(csp):
    return {d.split()[0]: " ".join(d.split()[1:]) for d in (x.strip() for x in csp.split(";")) if d}


html = sys.argv[1]
raiz = os.path.dirname(os.path.abspath(html))
repo = os.path.dirname(raiz)
r = _Revisor()
r.feed(open(html, encoding="utf-8").read())
problemas = list(r.problemas)

js = os.path.join(raiz, "app.js")
if os.path.exists(js) and re.search(r"""\sstyle=["']""", open(js, encoding="utf-8").read()):
    problemas.append("app.js arma atributos style (usa data-estilo)")

meta = directivas(r.csp or "")
for d, v in meta.items():
    if "'unsafe-inline'" in v or "'unsafe-eval'" in v:
        problemas.append(f"{d} permite unsafe-inline/unsafe-eval")

plantilla = os.path.join(repo, "infra", "plantilla-aws.yaml")
m = re.search(r"^\s*ContentSecurityPolicy: \"([^\"]+)\"", open(plantilla, encoding="utf-8").read(), re.M)
if not m:
    problemas.append("la plantilla no define la CSP como cabecera")
else:
    cab = directivas(m.group(1))
    if cab.get("frame-ancestors") != "'none'":
        problemas.append("la cabecera no trae frame-ancestors 'none'")
    cab.pop("frame-ancestors", None)
    if cab != meta:
        problemas.append(f"la CSP de la cabecera y la de la <meta> no coinciden: {cab} vs {meta}")

print("OK: CSP sin codigo ni estilos en linea, y la cabecera coincide con la <meta>" if not problemas
      else "PROBLEMAS: " + "; ".join(problemas))
sys.exit(0 if not problemas else 1)
