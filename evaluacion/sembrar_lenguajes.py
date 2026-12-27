"""Crea los casos de reutilización en Java y PHP (OE8): ramas oe8/<ID> sin historia común con main.

Uso: python3 sembrar_lenguajes.py DIRECTORIO_NUEVO

Cada rama contiene solo un proyecto mínimo (copia de pruebas/maven o pruebas/php) y un workflow que invoca
seguro.yml por SHA, como lo haría otro repositorio. El primer commit es el proyecto limpio y el segundo, el
único problema sembrado. No sube nada: la subida de cada rama lanza su ejecución.
El composer.lock del caso HD se genera con la imagen oficial de Composer (requiere Docker).
"""
import os
import random
import shutil
import subprocess
import sys

DESTINO = os.path.abspath(sys.argv[1])
RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHA = 'cf28727'  # versión de la plantilla fijada para la campaña
COMPOSER = 'composer:2'
rnd = random.Random(20261107)
ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
TOKEN = 'ghp_' + ''.join(rnd.choice(ALNUM) for _ in range(36))  # ficticio e inválido, el mismo de C01


def sh(*args, cwd=DESTINO):
    return subprocess.run(args, cwd=cwd, check=True, text=True, capture_output=True, encoding='utf-8').stdout.strip()


def escribir(ruta, texto):
    ruta = os.path.join(DESTINO, ruta)
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    with open(ruta, 'w', encoding='utf-8', newline='\n') as f:
        f.write(texto)


def reemplazar(ruta, viejo, nuevo):
    with open(os.path.join(DESTINO, ruta), encoding='utf-8') as f:
        texto = f.read()
    assert texto.count(viejo) == 1, (ruta, viejo)
    escribir(ruta, texto.replace(viejo, nuevo))


def workflow(lenguaje, sha):
    return f"""name: validacion

on: push

permissions:
  contents: read

jobs:
  seguro:
    uses: tfm-secdevops-unir/secdevops-pipeline/.github/workflows/seguro.yml@{sha}
    permissions:
      contents: read
      id-token: write
      security-events: write
    with:
      proyectos-{lenguaje}: '["app"]'
      imagenes: '["app"]'
      semgrep-config: p/{lenguaje} p/owasp-top-ten
"""


def composer_phpmailer():
    reemplazar('app/composer.json', '    "require-dev"', '    "require": {\n        "phpmailer/phpmailer": "6.4.0"\n    },\n    "require-dev"')
    sh('docker', 'run', '--rm', '-e', 'COMPOSER_NO_SECURITY_BLOCKING=1', '-e', 'COMPOSER_NO_AUDIT=1', '-v', f'{DESTINO}/app:/app', COMPOSER,
       'update', 'phpmailer/phpmailer', '--no-install', '--ignore-platform-reqs', '--no-interaction')


JAVA = 'app/src/main/java/App.java'
PHP = 'app/src/index.php'
# ID: (lenguaje, resultado esperado, regla, descripción, cambio)
CASOS = {
    'JL': ('java', 'pasar', '', 'Proyecto Java sin problemas', None),
    'JS': ('java', 'bloquear', 'R1', 'Token ficticio con formato ghp_ en App.java',
           lambda: reemplazar(JAVA, 'public class App {\n', f'public class App {{\n    static final String TOKEN = "{TOKEN}";\n\n')),
    'JC': ('java', 'bloquear', 'R2', 'Lector de XML que admite entidades externas',
           lambda: reemplazar(JAVA, 'public class App {\n', 'import java.io.File;\nimport javax.xml.parsers.DocumentBuilderFactory;\nimport org.w3c.dom.Document;\n\n'
                              'public class App {\n    static Document leer(File archivo) throws Exception {\n'
                              '        DocumentBuilderFactory fabrica = DocumentBuilderFactory.newInstance();\n'
                              '        return fabrica.newDocumentBuilder().parse(archivo);\n    }\n\n')),
    'JD': ('java', 'bloquear', 'R3', 'log4j-core 2.14.1 como dependencia de producción',
           lambda: reemplazar('app/pom.xml', '  <dependencies>\n', '  <dependencies>\n    <dependency>\n      <groupId>org.apache.logging.log4j</groupId>\n'
                              '      <artifactId>log4j-core</artifactId>\n      <version>2.14.1</version>\n    </dependency>\n')),
    'JI': ('java', 'bloquear', 'R6', 'Imagen base de Java sobre Alpine 3.19, sin soporte desde 2025',
           lambda: reemplazar('app/Dockerfile', 'FROM eclipse-temurin:21-jre-alpine@sha256:ac05c3c42b7c2f1a52c9bd52f01041fa1958231b15ebeae7420429cbc5baf474',
                              'FROM eclipse-temurin:21.0.2_13-jre-alpine')),
    'HL': ('php', 'pasar', '', 'Proyecto PHP sin problemas', None),
    'HS': ('php', 'bloquear', 'R1', 'Token ficticio con formato ghp_ en index.php',
           lambda: reemplazar(PHP, '<?php\n', f"<?php\n\nconst TOKEN = '{TOKEN}';\n")),
    'HC': ('php', 'bloquear', 'R2', 'Orden del sistema construida con un parámetro de la petición',
           lambda: reemplazar(PHP, '<?php\n', "<?php\n\nif (isset($_GET['host'])) {\n    exec('ping -c 1 ' . $_GET['host']);\n}\n")),
    'HD': ('php', 'bloquear', 'R3', 'phpmailer 6.4.0 como dependencia de producción', composer_phpmailer),
    'HI': ('php', 'bloquear', 'R6', 'Imagen base php:7.4, sin soporte desde 2022',
           lambda: reemplazar('app/Dockerfile', 'FROM php:8.3-cli-alpine@sha256:66e726c387bd539888c3d05f4e2c8b03c85566805a02476fdfb7ca8d3592c2db', 'FROM php:7.4-cli-alpine')),
}


def main():
    os.makedirs(DESTINO)  # falla si ya existe: no se pisa nada
    sha = subprocess.run(['git', '-C', RAIZ, 'rev-parse', f'{SHA}^{{commit}}'], check=True, text=True, capture_output=True).stdout.strip()
    sh('git', 'init', '-q')
    sh('git', 'config', 'core.autocrlf', 'false')
    for lenguaje, origen in (('java', 'maven'), ('php', 'php')):
        sh('git', 'checkout', '-q', '--orphan', f'base-{lenguaje}')
        for f in os.listdir(DESTINO):
            if f != '.git':
                shutil.rmtree(os.path.join(DESTINO, f))
        for ruta in sh('git', 'ls-files', f'pruebas/{origen}', cwd=RAIZ).splitlines():
            texto = subprocess.run(['git', '-C', RAIZ, 'show', f'{sha}:{ruta}'], check=True, capture_output=True).stdout.decode('utf-8')
            escribir(ruta.replace(f'pruebas/{origen}', 'app', 1), texto)
        escribir('.github/workflows/validacion.yml', workflow(lenguaje, sha))
        sh('git', 'add', '-A')
        sh('git', 'commit', '-qm', f'Proyecto mínimo de {lenguaje} que invoca la plantilla por SHA')
    for i, (lenguaje, _, _, texto, cambio) in CASOS.items():
        sh('git', 'checkout', '-q', '-b', f'oe8/{i}', f'base-{lenguaje}')
        if cambio:
            cambio()
            sh('git', 'commit', '-qam', f'{i}: {texto}')
        print(i, sh('git', 'show', '--stat', '--format=%h %s').splitlines()[0], '|', sh('git', 'diff', '--shortstat', f'base-{lenguaje}') or 'sin cambios', flush=True)


if __name__ == '__main__':
    main()
