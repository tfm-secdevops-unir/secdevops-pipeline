# Secretos en el historial, sin verificarlos contra el proveedor.
# jq quita el secreto en claro antes de guardar el informe.
contenedor=$TRUFFLEHOG
docker run --rm -v "$PWD/app:/repo" "$contenedor" \
  git file:///repo --branch HEAD --no-verification --no-update --json --fail |
  jq -c 'del(.Raw, .RawV2)' > informes/trufflehog.json
