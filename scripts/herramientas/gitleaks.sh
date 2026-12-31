# Secretos en el historial del commit analizado.
# --log-opts=HEAD: sin él, Gitleaks revisa también las ramas de otros cambios.
contenedor=$GITLEAKS
docker run --rm -v "$PWD/app:/repo" -v "$PWD/informes:/out" "$contenedor" \
  git /repo --log-opts=HEAD --redact --exit-code 2 --no-banner \
  --report-format json --report-path /out/gitleaks.json ${GITLEAKS_EXTRA:+"$GITLEAKS_EXTRA"}
