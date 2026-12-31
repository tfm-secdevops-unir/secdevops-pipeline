#!/usr/bin/env bash
# Campaña de evaluación: todas las ejecuciones usan la misma copia de las bases de vulnerabilidades.
# La primera ejecución en la rama por defecto crea la copia; las demás solo la leen.

congelar() {  # congelar ENCONTRADA VARIABLE=VALOR...
  if [ "$1" = true ]; then
    shift
    printf '%s\n' "$@" >> "$GITHUB_ENV"
  elif [ "$GITHUB_REF_NAME" != "$RAMA_DEFECTO" ]; then
    echo "::error::No existe la instantánea de las bases. Lanza antes la campaña en $RAMA_DEFECTO para crearla."
    exit 1
  fi
}

congelar "$HIT_TRIVY" TRIVY_SKIP_DB_UPDATE=true TRIVY_SKIP_JAVA_DB_UPDATE=true TRIVY_SKIP_CHECK_UPDATE=true
if [ "$MODO" = completo ]; then
  congelar "$HIT_ALTERNATIVA" DC_ACTUALIZAR=--noupdate GRYPE_DB_AUTO_UPDATE=false GRYPE_DB_VALIDATE_AGE=false
fi
