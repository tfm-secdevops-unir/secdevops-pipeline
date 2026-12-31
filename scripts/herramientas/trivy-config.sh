# Errores de configuración en el Dockerfile.
contenedor=$TRIVY
docker run --rm -v "$PWD/app:/repo" -w /repo -v "$PWD/informes:/out" -v "$HOME/.cache/trivy:/root/.cache/trivy" \
  -e TRIVY_SKIP_DB_UPDATE -e TRIVY_SKIP_JAVA_DB_UPDATE -e TRIVY_SKIP_CHECK_UPDATE "$contenedor" \
  config --misconfig-scanners dockerfile --format json --output /out/trivy-config.json --quiet "$CONTEXTO"
