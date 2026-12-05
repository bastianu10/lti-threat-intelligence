"""Comprueba que el hash del <script> en linea coincide con el de la CSP del panel (F-4). Uso: python3 csp_hash.py index.html"""
import base64, hashlib, re, sys
from html.parser import HTMLParser


class _Scripts(HTMLParser):
    """Extrae los scripts en linea con el parser de HTML de la biblioteca estandar (no con expresiones regulares)."""

    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.en_linea, self._dentro, self._buf = [], False, []

    def handle_starttag(self, tag, attrs):
        if tag == "script" and not dict(attrs).get("src"):
            self._dentro, self._buf = True, []

    def handle_endtag(self, tag):
        if tag == "script" and self._dentro:
            self.en_linea.append("".join(self._buf))
            self._dentro = False

    def handle_data(self, data):
        if self._dentro:
            self._buf.append(data)


t = open(sys.argv[1], encoding="utf-8").read()
p = _Scripts()
p.feed(t)
scripts = p.en_linea
real = {"sha256-" + base64.b64encode(hashlib.sha256(s.encode("utf-8")).digest()).decode() for s in scripts}
csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', t).group(1)
declarados = set(re.findall(r"'(sha256-[A-Za-z0-9+/=]+)'", csp))
ok = real == declarados and len(scripts) == 1
print("OK: el hash de la CSP coincide con el script en linea" if ok else f"DISTINTO: real={real} csp={declarados}")
sys.exit(0 if ok else 1)
