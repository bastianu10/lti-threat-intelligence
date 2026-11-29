#!/usr/bin/env bash
# Aplica las migraciones de la base: metricas/alertas (api) y alta de activos del panel (inventario_panel).
# La base es PRIVADA (sin IP publica; el SG solo admite a las Lambdas y a la CMDB). Por eso este script:
#   1) lee el endpoint de RDS, el secret maestro y la instancia CMDB del stack;
#   2) toma la clave maestra de Secrets Manager (no hace falta CLAVE_RDS en .env.local);
#   3) abre un tunel SSM a RDS via la CMDB y corre las migraciones por 127.0.0.1.
# Es seguro repetirlo. Requiere el session-manager-plugin (brew install --cask session-manager-plugin).
# Uso: bash scripts/migrar.sh
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env.local ] && { set -a; source .env.local; set +a; }
PERFIL=${AWS_PROFILE:-lti}; REGION=${AWS_REGION:-us-east-2}; STACK=${STACK:-lti-prototipo}
PUERTO_LOCAL=${PUERTO_LOCAL:-15432}     # puerto alto poco comun, para no chocar con un Postgres local (5432/5433)
RDS_ID=${RDS_ID:-lti-rds}

echo "Leyendo datos del stack ($STACK)..."
RDS_HOST=$(aws rds describe-db-instances --db-instance-identifier "$RDS_ID" --profile "$PERFIL" --region "$REGION" \
  --query 'DBInstances[0].Endpoint.Address' --output text)
SECRET=$(aws rds describe-db-instances --db-instance-identifier "$RDS_ID" --profile "$PERFIL" --region "$REGION" \
  --query 'DBInstances[0].MasterUserSecret.SecretArn' --output text)
CMDB=$(aws cloudformation describe-stack-resource --stack-name "$STACK" --logical-resource-id InstanciaCMDB \
  --profile "$PERFIL" --region "$REGION" --query StackResourceDetail.PhysicalResourceId --output text)
[ -n "$RDS_HOST" ] && [ -n "$CMDB" ] && [ "$SECRET" != "None" ] || { echo "No se pudieron leer RDS/secret/CMDB del stack"; exit 1; }
CLAVE=$(aws secretsmanager get-secret-value --secret-id "$SECRET" --profile "$PERFIL" --region "$REGION" \
  --query SecretString --output text | python3 -c 'import sys,json;print(json.load(sys.stdin)["password"])')
echo "RDS: $RDS_HOST   CMDB: $CMDB"

# El puerto local DEBE estar libre: si ya hay algo escuchando (p. ej. un Postgres local), el tunel no
# tomaria el puerto y la migracion se conectaria al servicio equivocado ("Server refuses SSL" o peor).
if python3 -c "import socket;s=socket.socket();s.settimeout(1);s.connect(('127.0.0.1',$PUERTO_LOCAL));s.close()" 2>/dev/null; then
  echo "El puerto local $PUERTO_LOCAL ya esta ocupado. Reintenta con otro: PUERTO_LOCAL=15433 bash scripts/migrar.sh"; exit 1
fi

echo "Abriendo tunel SSM a RDS por la CMDB (127.0.0.1:$PUERTO_LOCAL)..."
aws ssm start-session --target "$CMDB" --document-name AWS-StartPortForwardingSessionToRemoteHost \
  --parameters "{\"host\":[\"$RDS_HOST\"],\"portNumber\":[\"5432\"],\"localPortNumber\":[\"$PUERTO_LOCAL\"]}" \
  --profile "$PERFIL" --region "$REGION" >/dev/null 2>&1 &
TUNEL=$!
# Cerrar el tunel completo: matar solo a `aws` deja vivo al session-manager-plugin hijo, que es el que
# escucha en el puerto (asi quedaban tuneles huerfanos). El puerto estaba libre antes de abrir el tunel,
# asi que lo que escuche en el ahora es nuestro.
cerrar_tunel() {
  pkill -P "$TUNEL" 2>/dev/null || true
  kill "$TUNEL" 2>/dev/null || true
  lsof -nP -tiTCP:"$PUERTO_LOCAL" -sTCP:LISTEN 2>/dev/null | xargs kill 2>/dev/null || true
}
trap cerrar_tunel EXIT

printf "Esperando el tunel"
LISTO=""
for _ in $(seq 1 30); do
  if python3 -c "import socket;s=socket.socket();s.settimeout(1);s.connect(('127.0.0.1',$PUERTO_LOCAL));s.close()" 2>/dev/null; then
    LISTO=1; echo " listo"; break; fi
  printf "."; sleep 1
done
[ -n "$LISTO" ] || { echo; echo "No se abrio el tunel SSM. ¿Instalaste session-manager-plugin y tienes permiso de SSM a $CMDB?"; exit 1; }

# La CA sigue verificando el certificado de RDS; solo se omite el match del hostname porque el endpoint
# local es 127.0.0.1 (el tunel SSM ya autentica el canal). rds.force_ssl=1 exige TLS: no se usa --sin-ssl.
COMUN=(--host 127.0.0.1 --port "$PUERTO_LOCAL" --password "$CLAVE"
       --ca-bundle backend/api_panel/rds-ca-bundle.pem --sin-verificar-hostname)
for mig in rds_migracion_api.py rds_migracion_inventario_panel.py rds_migracion_decisiones_panel.py; do
  echo "== $mig =="
  python3 "lambdas/$mig" "${COMUN[@]}"
done
echo "Migraciones aplicadas."
