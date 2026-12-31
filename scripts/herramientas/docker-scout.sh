# Vulnerabilidades en la imagen construida, según la base en la nube de Docker.
# Necesita cuenta de Docker Hub y root para leer el socket de Docker.
contenedor=$DOCKER_SCOUT
informe=informes/docker-scout.sarif
docker run --rm -u root -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD/informes:/out" \
  -e DOCKER_SCOUT_HUB_USER -e DOCKER_SCOUT_HUB_PASSWORD "$contenedor" \
  cves "local://$IMAGEN" --format sarif --output /out/docker-scout.sarif
