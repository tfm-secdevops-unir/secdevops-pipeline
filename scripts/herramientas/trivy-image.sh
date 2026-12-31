# Vulnerabilidades en la imagen construida.
contenedor=$TRIVY
mkdir -p ~/.cache/trivy
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD/informes:/out" \
  -v "$HOME/.cache/trivy:/root/.cache/trivy" \
  -e TRIVY_SKIP_DB_UPDATE -e TRIVY_SKIP_JAVA_DB_UPDATE -e TRIVY_SKIP_CHECK_UPDATE "$contenedor" \
  image --scanners vuln --format json --output /out/trivy-image.json --quiet "$IMAGEN"
