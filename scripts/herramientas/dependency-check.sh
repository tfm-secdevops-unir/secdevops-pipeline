# Vulnerabilidades en las dependencias de producción, según la NVD.
# Su contenedor no usa root: necesita permiso de escritura en la caché y en informes.
contenedor=$DEPENDENCY_CHECK
informe=informes/dependency-check-report.json
cache=~/.cache/dependency-check
mkdir -p "$cache" && chmod -R 777 "$cache" && chmod 777 informes
docker run --rm -v "$PWD/app:/src:ro" -v "$PWD/informes:/report" \
  -v "$cache:/usr/share/dependency-check/data" "$contenedor" \
  --scan /src --project app --format JSON --out /report \
  ${NVD_API_KEY:+--nvdApiKey "$NVD_API_KEY"} ${DC_ACTUALIZAR:+"$DC_ACTUALIZAR"} \
  --nodeAuditSkipDevDependencies --nodePackageSkipDevDependencies --disableYarnAudit --disablePnpmAudit \
  --exclude '**/node_modules/**' --exclude '**/.git/**'
