# Ataques básicos contra la aplicación en marcha.
# Su contenedor no usa root: necesita permiso de escritura en informes.
contenedor=$ZAP
chmod 777 informes
docker run --rm --network host -v "$PWD/informes:/zap/wrk:rw" "$contenedor" \
  zap-baseline.py -t "$URL" -J zap.json -r zap.html -I
