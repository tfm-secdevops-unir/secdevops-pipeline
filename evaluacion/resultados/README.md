# Resultados de la campaña de evaluación

Medidos el 26 y el 27 de diciembre de 2026 con `seguro.yml` y `base.yml` en el commit `cf28727`, la fecha de referencia 2026-11-07 y la semilla 20261107. Los generan `ejecutar.py` y, en `lenguajes-*`, sus mismas funciones.

| Archivos | Contenido |
|---|---|
| `campana-*` | 24 casos, tres repeticiones en modo completo. L01 y C06 están en sus propios archivos |
| `L01-*`, `C06-*` | Pipeline base (10), seguro en modo operativo (10) y seguro en modo completo (3) |
| `campana-adicionales-L01-C06.csv` | Una ejecución más de L01 y C06, lanzada con la primera repetición |
| `C01-*`, `C04-*`, `C08-*` | Series de 10 ejecuciones para el tiempo hasta el bloqueo |
| `C05-regla-nosql-*` | C05 con la regla de inyección NoSQL que `seguro.yml` incluye ahora por defecto: tres repeticiones en modo completo, el 31 de diciembre, con la regla pasada en `semgrep-config` al commit `cf28727`. Las filas de C05 en `campana-*` se midieron sin ella |
| `lenguajes-*` | Los diez casos de Java y PHP creados con `sembrar_lenguajes.py`: modo operativo, una vez, sin fecha de referencia fijada |
| `aviso-local.csv` | Tiempo del hook de pre-commit en una máquina local. La invocación 0 es de calentamiento y se descarta |

`resultados` tiene una fila por ejecución y `duraciones`, una por job y por paso. `run_id` identifica la ejecución en GitHub Actions; sus artefactos caducan a los 90 días.

Las filas de la primera repetición se reconstruyeron a partir de las ejecuciones de GitHub y sus evidencias con las funciones de `ejecutar.py`. La semilla no quedó registrada en ellas: se completó después de comprobar que el orden de lanzamiento coincide con el que produce.
