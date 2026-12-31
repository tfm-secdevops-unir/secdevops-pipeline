# Vulnerabilidades en la imagen construida.
contenedor=$GRYPE
mkdir -p ~/.cache/grype
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$HOME/.cache/grype:/.cache/grype" \
  -e GRYPE_DB_AUTO_UPDATE -e GRYPE_DB_VALIDATE_AGE "$contenedor" \
  "docker:$IMAGEN" -o json -q > informes/grype.json
