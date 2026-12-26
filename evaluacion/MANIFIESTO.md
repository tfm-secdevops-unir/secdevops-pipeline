# Manifiesto de congelación de la campaña

Recoge todo lo que debe permanecer fijo durante la campaña de evaluación (fase F5), y lo que no se puede fijar y por eso se registra como amenaza a la validez (apartado 4.3.5 de la memoria). Los campos marcados con *(campaña)* se completan al lanzar la primera ejecución.

## Versiones de código

| Elemento | Valor |
|---|---|
| Pipeline (`secdevops-pipeline`) | SHA fijado en `ci.yml` de expense-tracker: *(campaña)* |
| Aplicación (`expense-tracker`) | `develop` en *(campaña)*; ramas `caso/*`, un commit por delante |
| Catálogo | `evaluacion/catalogo.csv` en el SHA del pipeline |
| Política | `POLITICA-SEGURIDAD.md` y `politica/fin-de-vida.json` en el SHA del pipeline |
| Fecha de referencia de las excepciones | *(campaña)*, en `--fecha` de `ejecutar.py` |
| Semilla del orden aleatorio | *(campaña)*, en `--semilla` de `ejecutar.py` |

## Herramientas (fijadas por versión y digest en `seguro.yml`)

| Herramienta | Imagen |
|---|---|
| Gitleaks | `zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0…abbb7f` |
| TruffleHog | `trufflesecurity/trufflehog:3.99.8@sha256:674b2f18…ba4a3a` |
| Semgrep | `semgrep/semgrep:1.183.0@sha256:2e45517a…2fb0` |
| Trivy | `aquasec/trivy:0.76.2@sha256:8f6bb947…68fb` |
| Grype | `anchore/grype:v0.121.1@sha256:6b06708b…44a9` |
| Docker Scout | `docker/scout-cli:1.30.0@sha256:01f7e63d…d588` (requiere los *secrets* `DOCKERHUB_USUARIO` y `DOCKERHUB_TOKEN`) |
| OWASP Dependency-Check | `owasp/dependency-check:13.0.0@sha256:0e8f69ad…020a` |
| OWASP ZAP | `ghcr.io/zaproxy/zaproxy:2.17.0@sha256:9624669d…328af` |

Las acciones de GitHub (`checkout`, `cache`, `upload-artifact`, etc.) están fijadas por SHA en los workflows.

## Bases de vulnerabilidades

En la campaña, `ejecutar.py` envía `fecha-referencia`, y con ella seguro.yml:
1. Usa una caché con clave fija (`trivy-db-congelada-<fecha>`, `trivy-imagen-db-congelada-<fecha>`, `grype-db-congelada-<fecha>` y `dependency-check-congelada-<fecha>`), sin claves de reserva.
2. Si encuentra la instantánea, ejecuta Trivy con `--skip-db-update`, `--skip-java-db-update` y `--skip-check-update`, Grype con `GRYPE_DB_AUTO_UPDATE=false` y `GRYPE_DB_VALIDATE_AGE=false`, y Dependency-Check con `--noupdate`.
3. Si no la encuentra en una rama de caso, el job falla. Solo la rama por defecto (`develop`) puede crearla, porque su caché es la única visible desde las demás ramas.
4. Guarda en `informes/bd-*` la versión usada: `metadata.json` de Trivy (UpdatedAt), `grype db status` y la fecha de los ficheros de Dependency-Check.

**Procedimiento:** lanzar primero la campaña en `develop` en modo completo con la misma `--fecha`. Así se crean las cuatro instantáneas, y después ya se pueden lanzar los casos. Hay que anotar aquí la fecha y la hora de creación y el valor de UpdatedAt.

| Base | Instantánea (UpdatedAt) |
|---|---|
| Trivy (dependencias) | *(campaña)* |
| Trivy (imagen) | *(campaña)* |
| Grype | *(campaña)* |
| Dependency-Check (NVD) | *(campaña)* |

GitHub elimina las cachés que llevan 7 días sin usarse. Si la campaña se detiene más tiempo, la instantánea se pierde y hay que volver a crearla y anotarlo.

## Lo que no se puede fijar (amenazas a la validez)

| Elemento | Motivo | Cómo se registra |
|---|---|---|
| `apk upgrade` en las imágenes de backend y frontend | La imagen depende del día de construcción, aunque la base esté fijada por digest | Digest de la imagen construida y SBOM (`sbom.cdx.json`) en cada ejecución |
| Paquetes de reglas de Semgrep (`p/javascript`, `p/nodejs`, `p/expressjs`, `p/owasp-top-ten`) | Se descargan del registro en cada ejecución | Fecha de la ejecución; se comprueba que el resultado de los casos de SAST no varía entre repeticiones |
| Imagen del ejecutor (`ubuntu-24.04`) | GitHub la actualiza cada semana | Versión de la imagen que aparece en el registro de cada job |
| Base de vulnerabilidades de Docker Scout | Scout la consulta en la nube de Docker en cada análisis; no admite una copia local | Fecha y hora de cada ejecución; se informa la variación entre repeticiones y se compara con Trivy y Grype (congeladas) |
| `mongo:7` del staging | Etiqueta sin digest; solo afecta al DAST | Registro del job `dast` |
| Carga de los ejecutores compartidos | No se controla | Hora de cada ejecución en `duraciones.csv` |
