#!/usr/bin/env bash
# Diagnostico de SOLO LECTURA (por que u_panel_alta no ve a los usuarios en el alta de activos).
# Abre un tunel SSM a RDS por la CMDB, toma la clave maestra de Secrets Manager y corre
# lambdas/diagnostico_tenant.py como maestro. No escribe nada. Borrable despues de usar.
# Uso: bash scripts/diagnostico.sh
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env.local ] && { set -a; source .env.local; set +a; }
PERFIL=${AWS_PROFILE:-lti}; REGION=${AWS_REGION:-us-east-2}; STACK=${STACK:-lti-prototipo}
PUERTO_LOCAL=${PUERTO_LOCAL:-15432}; RDS_ID=${RDS_ID:-lti-rds}

RDS_HOST=$(aws rds describe-db-instances --db-instance-identifier "$RDS_ID" --profile "$PERFIL" --region "$REGION" \
  --query 'DBInstances[0].Endpoint.Address' --output text)
SECRET=$(aws rds describe-db-instances --db-instance-identifier "$RDS_ID" --profile "$PERFIL" --region "$REGION" \
  --query 'DBInstances[0].MasterUserSecret.SecretArn' --output text)
CMDB=$(aws cloudformation describe-stack-resource --stack-name "$STACK" --logical-resource-id InstanciaCMDB \
  --profile "$PERFIL" --region "$REGION" --query StackResourceDetail.PhysicalResourceId --output text)
CLAVE=$(aws secretsmanager get-secret-value --secret-id "$SECRET" --profile "$PERFIL" --region "$REGION" \
  --query SecretString --output text | python3 -c 'import sys,json;print(json.load(sys.stdin)["password"])')

if python3 -c "import socket;s=socket.socket();s.settimeout(1);s.connect(('127.0.0.1',$PUERTO_LOCAL));s.close()" 2>/dev/null; then
  echo "El puerto local $PUERTO_LOCAL ya esta ocupado. Reintenta con otro: PUERTO_LOCAL=15433 bash scripts/diagnostico.sh"; exit 1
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
[ -n "$LISTO" ] || { echo; echo "No se abrio el tunel SSM. ¿session-manager-plugin instalado y permiso de SSM a $CMDB?"; exit 1; }

python3 lambdas/diagnostico_tenant.py --host 127.0.0.1 --port "$PUERTO_LOCAL" --password "$CLAVE" \
  --ca-bundle backend/api_panel/rds-ca-bundle.pem --sin-verificar-hostname
