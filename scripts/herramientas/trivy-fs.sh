# Vulnerabilidades en las dependencias de producción.
contenedor=$TRIVY
mkdir -p ~/.cache/trivy
docker run --rm -v "$PWD/app:/repo" -w /repo -v "$PWD/informes:/out" -v "$HOME/.cache/trivy:/root/.cache/trivy" \
  -e TRIVY_SKIP_DB_UPDATE -e TRIVY_SKIP_JAVA_DB_UPDATE "$contenedor" \
  fs --scanners vuln --format json --output /out/trivy-fs.json --quiet .
