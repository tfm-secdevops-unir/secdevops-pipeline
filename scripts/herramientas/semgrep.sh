# Código inseguro.
# --disable-nosem: un comentario en el código no puede saltarse la política.
contenedor=$SEMGREP
reglas=()
for paquete in $SEMGREP_CONFIG; do reglas+=(--config "$paquete"); done
docker run --rm -v "$PWD/app:/src" -w /src -v "$PWD/informes:/out" "$contenedor" \
  semgrep scan "${reglas[@]}" \
  --metrics=off --disable-nosem --json --output /out/semgrep.json --sarif-output /out/semgrep.sarif -q .
