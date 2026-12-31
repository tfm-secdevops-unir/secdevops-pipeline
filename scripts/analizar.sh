#!/usr/bin/env bash
# Ejecuta una herramienta y convierte su informe al resumen que lee la puerta.
# Uso: analizar.sh HERRAMIENTA [OBJETIVO]
# El comando de cada herramienta está en herramientas/HERRAMIENTA.sh.
# Sin "set -e": si la herramienta falla, hay que llegar al paso 3 para dejarlo escrito.
set -o pipefail # en "docker | jq", cuenta también el fallo de docker
herramienta=$1
objetivo=${2:-.}
carpeta=$(dirname "$0")
informe=informes/$herramienta.json
mkdir -p informes

# 1. Ejecutar la herramienta. Cada archivo define su contenedor y, si cambia, su informe.
inicio=$(date +%s.%N)
. "$carpeta/herramientas/$herramienta.sh"
codigo=$?

# 2. Sacar la versión de la etiqueta del contenedor: repo:v8.30.1@sha256... -> 8.30.1
version=${contenedor#*:}
version=${version%@*}
version=${version#v}

# 3. Escribir el resumen. Si la herramienta falló, queda como error y la puerta no pasa.
python3 "$carpeta/normalizar.py" "$herramienta" --version "$version" --objetivo "$objetivo" \
  --informe "$informe" --codigo "$codigo" --inicio "$inicio" \
  --fin-de-vida "$carpeta/../politica/fin-de-vida.json" \
  --salida "informes/resumen-$herramienta.json"
