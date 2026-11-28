#!/usr/bin/env bash
# Despliega el código de una Lambda que vive FUERA del stack (carpeta produccion/<funcion>/).
# Garantías:
#   1) El código vivo debe ser el registrado en produccion/MANIFIESTO.json (CodeSha256). Si no, alguien lo cambió por
#      fuera: se detiene, para no pisar ese cambio sin traerlo antes al repo.
#   2) Se parte del zip DESPLEGADO y solo se reemplazan los archivos propios de produccion/<funcion>/ (sin pruebas);
#      librerías empaquetadas y certificados se conservan tal cual.
#   3) Se muestra qué archivos cambian y se pide escribir SI. Con --ensayo no se despliega nada.
# Al terminar actualiza el hash en MANIFIESTO.json (revisar con git diff y hacer commit).
# Uso: bash scripts/desplegar_produccion.sh lti-notificador-rds [--ensayo]
set -euo pipefail
cd "$(dirname "$0")/.."
F=${1:?Indica la funcion, p. ej. lti-notificador-rds}; ENSAYO=0; [ "${2:-}" = "--ensayo" ] && ENSAYO=1
PERFIL=${AWS_PROFILE:-lti}; REGION=${AWS_REGION:-us-east-2}
A=(--profile "$PERFIL" --region "$REGION")
CARPETA=$(python3 -c 'import json,sys;print(json.load(open("produccion/MANIFIESTO.json"))["funciones"][sys.argv[1]]["carpeta"])' "$F")
ESPERADO=$(python3 -c 'import json,sys;print(json.load(open("produccion/MANIFIESTO.json"))["funciones"][sys.argv[1]]["sha"])' "$F")
VIVO=$(aws lambda get-function-configuration --function-name "$F" "${A[@]}" --query CodeSha256 --output text)
echo "Función: $F   carpeta: $CARPETA"
echo "  hash vivo:      $VIVO"
echo "  hash manifiesto: $ESPERADO"
if [ "$VIVO" != "$ESPERADO" ]; then
  echo "DETENIDO: el código vivo no es el registrado. Alguien lo cambió por fuera; tráelo al repo antes de desplegar."; exit 1
fi

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
curl -s -o "$TMP/vivo.zip" "$(aws lambda get-function --function-name "$F" "${A[@]}" --query Code.Location --output text)"
[ "$(openssl dgst -sha256 -binary "$TMP/vivo.zip" | base64)" = "$VIVO" ] || { echo "DETENIDO: la descarga no coincide con el hash vivo."; exit 1; }
cp "$TMP/vivo.zip" "$TMP/nuevo.zip"
( cd "$CARPETA" && find . -type f \( -name '*.py' -o -name '*.json' \) ! -name 'test_*' ! -path '*/__pycache__/*' | sed 's#^\./##' ) > "$TMP/propios.txt"
( cd "$CARPETA" && zip -q "$TMP/nuevo.zip" -@ < "$TMP/propios.txt" )
RC=0
python3 - "$TMP/vivo.zip" "$TMP/nuevo.zip" <<'PY' || RC=$?
import sys, zipfile, hashlib
a, b = (zipfile.ZipFile(x) for x in sys.argv[1:3])
nuevos = sorted(set(b.namelist()) - set(a.namelist()))
cambian = sorted(n for n in a.namelist() if hashlib.sha256(a.read(n)).digest() != hashlib.sha256(b.read(n)).digest())
print("  archivos que cambian:", cambian or "ninguno")
print("  archivos nuevos:     ", nuevos or "ninguno")
if not cambian and not nuevos:
    print("Nada que desplegar: el repo ya coincide con lo vivo."); sys.exit(3)
PY
[ $RC -eq 3 ] && exit 0; [ $RC -eq 0 ] || exit $RC
NUEVO_SHA=$(openssl dgst -sha256 -binary "$TMP/nuevo.zip" | base64)
echo "  hash nuevo:      $NUEVO_SHA"
if [ $ENSAYO = 1 ]; then echo "Ensayo: no se desplegó nada."; exit 0; fi
read -r -p "Escribe SI para desplegar $F: " R
[ "$R" = "SI" ] || { echo "Cancelado. No se cambió nada."; exit 0; }
aws lambda update-function-code --function-name "$F" --zip-file "fileb://$TMP/nuevo.zip" "${A[@]}" --query CodeSha256 --output text >/dev/null
aws lambda wait function-updated --function-name "$F" "${A[@]}"
FINAL=$(aws lambda get-function-configuration --function-name "$F" "${A[@]}" --query CodeSha256 --output text)
[ "$FINAL" = "$NUEVO_SHA" ] || { echo "AVISO: el hash desplegado ($FINAL) no es el esperado ($NUEVO_SHA)."; exit 1; }
python3 - "$F" "$FINAL" <<'PY'
import json, sys, datetime
m = json.load(open("produccion/MANIFIESTO.json"))
m["funciones"][sys.argv[1]]["sha"] = sys.argv[2]
m["funciones"][sys.argv[1]]["modificada"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
open("produccion/MANIFIESTO.json", "w").write(json.dumps(m, indent=2, ensure_ascii=False) + "\n")
PY
echo "Listo: $F = $FINAL. MANIFIESTO.json actualizado (revisa git diff y haz commit)."
echo "Reversión: el zip anterior tenía CodeSha256 $VIVO (se puede bajar de una versión publicada o reconstruir del commit previo)."
