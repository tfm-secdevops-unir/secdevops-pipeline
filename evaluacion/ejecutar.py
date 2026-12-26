"""Lanza los casos del catálogo, espera cada ejecución, descarga sus evidencias y escribe resultados.csv.

Requiere gh autenticado con permiso para lanzar workflows en el repositorio de la aplicación.

  python3 ejecutar.py --repo tfm-secdevops-unir/expense-tracker --casos C01,L01 --repeticiones 3 \
      --modo completo --fecha 2026-11-07 --semilla 20261107 --salida resultados.csv

Cada caso se ejecuta sobre su rama caso/<ID>; P02 y P03 se ejecutan sobre --ref-base con la entrada simular.
El orden se aleatoriza con la semilla, que queda registrada en el CSV.
"""
import argparse
import csv
import datetime
import glob
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import time

HERRAMIENTAS = ['gitleaks', 'trufflehog', 'semgrep', 'trivy-fs', 'dependency-check',
                'trivy-image', 'grype', 'docker-scout', 'trivy-config', 'docker-inspect', 'zap']
BLOQUEO = {'bloquear', 'indeterminado'}
RE_RUN = re.compile(r'/actions/runs/(\d+)')
FECHA_DEFECTO = '2026-11-07'
INTERVALO = 15      # segundos entre consultas del estado de una ejecución
TIMEOUT_MIN = 150   # Dependency-Check admite 90 min; margen para el resto

COLUMNAS_BASE = ['caso', 'tipo', 'capa', 'regla', 'clave', 'esperado', 'repeticion', 'intentos', 'pipeline', 'modo',
                 'config', 'semilla', 'ref', 'fecha_referencia', 'commit_sha', 'run_id', 'run_ids_previos',
                 'conclusion', 'decision', 'decision_origen', 'correcta', 'causa_fallo',
                 'motivo_esperado_presente', 'duracion_total_s', 't_bloqueo_s', 't_puerta_previa_s',
                 't_puerta_final_s', 'sha256_evidencias', 'error']
COLUMNAS_HERRAMIENTA = [f'{h}_{campo}' for h in HERRAMIENTAS
                        for campo in ('estado', 'hallazgos', 'duracion_s', 'detecta')]
COLUMNAS = COLUMNAS_BASE + COLUMNAS_HERRAMIENTA
COLUMNAS_DURACIONES = ['caso', 'repeticion', 'run_id', 'nivel', 'job', 'paso', 'inicio', 'fin', 'duracion_s',
                       'conclusion']


class GhError(RuntimeError):
    pass


def gh(*args, intentos=3, espera=5, combinar=False):
    """Ejecuta gh. Reintenta los errores (red, API) y devuelve stdout, o stdout+stderr con combinar=True."""
    error = ''
    for n in range(intentos):
        p = subprocess.run(['gh', *args], capture_output=True, text=True)
        if p.returncode == 0:
            return p.stdout + ('\n' + p.stderr if combinar else '')
        error = (p.stderr or p.stdout).strip()
        if n < intentos - 1:
            time.sleep(espera * (n + 1))
    raise GhError(f"gh {' '.join(args[:3])}: {error}")


def fecha(texto):
    """Fecha ISO de la API de GitHub; None si falta o es el valor vacío 0001-01-01."""
    if not texto:
        return None
    d = datetime.datetime.fromisoformat(texto.replace('Z', '+00:00'))
    return None if d.year < 2000 else d


def segundos(inicio, fin, decimales=1):
    if inicio is None or fin is None or fin < inicio:  # los jobs omitidos traen marcas inconsistentes
        return ''
    return round((fin - inicio).total_seconds(), decimales)


def fecha_iso(texto):
    if texto:
        datetime.date.fromisoformat(texto)
    return texto


def lanzar(repo, ref, entradas):
    antes = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=5)
    args = ['workflow', 'run', 'ci.yml', '-R', repo, '--ref', ref]
    for clave, valor in entradas.items():
        args += ['-f', f'{clave}={valor}']
    salida = gh(*args, intentos=1, combinar=True)  # sin reintento propio: podría duplicar la ejecución
    m = RE_RUN.search(salida)
    if m:
        return int(m.group(1))
    for _ in range(60):  # respaldo: gh run list tarda en mostrar las ejecuciones nuevas
        time.sleep(5)
        runs = json.loads(gh('run', 'list', '-R', repo, '-w', 'ci.yml', '-b', ref, '-e', 'workflow_dispatch',
                             '-L', '5', '--json', 'databaseId,createdAt'))
        nuevas = [r for r in runs if fecha(r['createdAt']) >= antes]
        if nuevas:
            return min(nuevas, key=lambda r: r['createdAt'])['databaseId']
    raise RuntimeError(f'no apareció la ejecución de {ref}')


def esperar(repo, run):
    limite = time.time() + TIMEOUT_MIN * 60
    while True:
        try:
            v = json.loads(gh('run', 'view', str(run), '-R', repo, '--json', 'status,conclusion'))
            if v['status'] == 'completed':
                return
        except GhError:
            pass  # un fallo puntual de la API no interrumpe la espera
        if time.time() > limite:
            subprocess.run(['gh', 'run', 'cancel', str(run), '-R', repo], capture_output=True)
            raise TimeoutError(f'la ejecución {run} superó {TIMEOUT_MIN} min')
        time.sleep(INTERVALO)


def evidencias(repo, run, destino):
    """Descarga el artefacto evidencias y devuelve el hash del conjunto ('' si no hay archivos)."""
    os.makedirs(destino, exist_ok=True)
    try:
        gh('run', 'download', str(run), '-R', repo, '-n', 'evidencias', '-D', destino)
    except GhError:
        pass  # sin artefacto: se detecta después como sin-evidencias
    h = hashlib.sha256()
    archivos = 0
    for ruta in sorted(glob.glob(os.path.join(destino, '**', '*'), recursive=True)):
        if os.path.isfile(ruta):
            archivos += 1
            h.update(os.path.relpath(ruta, destino).encode())
            with open(ruta, 'rb') as f:
                h.update(f.read())
    return h.hexdigest() if archivos else ''


def leer_json(ruta):
    try:
        with open(ruta) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def decisiones(destino):
    return (leer_json(os.path.join(destino, 'decision-final', 'decision.json')),
            leer_json(os.path.join(destino, 'decision-previa', 'decision-previa.json')))


def causa_fallo(vista, final, previa, sha, pipeline):
    """Etiqueta la causa por la que una ejecución no sirve como medida. Vacía si es válida."""
    if pipeline == 'base':
        return ''  # base.yml no genera decisión: no hay nada que reintentar
    conclusion = (vista or {}).get('conclusion')
    if conclusion == 'startup_failure':
        return 'startup_failure'
    if conclusion == 'cancelled':
        return 'cancelado'
    if conclusion == 'timed_out':
        return 'tiempo-agotado'
    if not sha:
        return 'sin-evidencias'
    if not (final or previa):
        return 'sin-decision'
    return ''


def motivo_presente(clave, final, previa):
    """¿Aparece la clave del caso en los motivos de las puertas? (campo 'motivos' de decision.json)"""
    if not clave:
        return ''
    motivos = [m for d in (previa, final) if d for m in (d.get('motivos') or [])]
    return bool(re.search(clave, json.dumps(motivos, ensure_ascii=False), re.I))


def duraciones(caso, repeticion, run, vista):
    filas = []
    for job in vista.get('jobs', []):
        ini, fin = fecha(job.get('startedAt')), fecha(job.get('completedAt'))
        filas.append({'caso': caso, 'repeticion': repeticion, 'run_id': run, 'nivel': 'job', 'job': job['name'],
                      'paso': '', 'inicio': ini.isoformat() if ini else '', 'fin': fin.isoformat() if fin else '',
                      'duracion_s': segundos(ini, fin), 'conclusion': job.get('conclusion') or ''})
        for paso in job.get('steps', []):
            ini, fin = fecha(paso.get('startedAt')), fecha(paso.get('completedAt'))
            filas.append({'caso': caso, 'repeticion': repeticion, 'run_id': run, 'nivel': 'paso',
                          'job': job['name'], 'paso': paso['name'], 'inicio': ini.isoformat() if ini else '',
                          'fin': fin.isoformat() if fin else '', 'duracion_s': segundos(ini, fin),
                          'conclusion': paso.get('conclusion') or ''})
    return filas


def tiempos_puertas(vista):
    """Fin de cada puerta, en segundos desde el inicio de la ejecución."""
    inicio = fecha(vista.get('startedAt'))
    t = {'puerta-previa': '', 'puerta': ''}
    for job in vista.get('jobs', []):
        nombre = job['name'].split(' / ')[-1]
        if nombre in t:
            t[nombre] = segundos(inicio, fecha(job.get('completedAt')))
    return t['puerta-previa'], t['puerta']


def fila(caso, repeticion, args, ref, intentos, previos, d):
    vista, run, destino = d['vista'], d['run'], d['destino']
    final, previa = d['final'], d['previa']
    decision = (final or previa or {}).get('decision', 'sin-decision')
    r = {c: '' for c in COLUMNAS}
    r.update({
        'caso': caso['id'], 'tipo': caso['tipo'], 'capa': caso['capa'], 'regla': caso['regla'],
        'clave': caso['clave'], 'esperado': caso['esperado'], 'repeticion': repeticion, 'intentos': intentos,
        'pipeline': args.pipeline, 'modo': args.modo, 'config': args.config, 'semilla': args.semilla, 'ref': ref,
        'fecha_referencia': args.fecha, 'run_id': run or '', 'run_ids_previos': ' '.join(map(str, previos)),
        'decision': decision, 'decision_origen': 'final' if final else 'previa' if previa else '',
        'correcta': decision == caso['esperado'], 'causa_fallo': d['causa'],
        'sha256_evidencias': d['sha'], 'error': d['error'],
    })
    if vista:
        t_previa, t_final = tiempos_puertas(vista)
        # Tiempo hasta el bloqueo: fin de la puerta que decide bloquear (o indeterminado). En modo completo la
        # puerta previa lleva continue-on-error, así que se usa la decisión, no la conclusión del job.
        t_bloqueo = ''
        if previa and previa.get('decision') in BLOQUEO:
            t_bloqueo = t_previa
        elif final and final.get('decision') in BLOQUEO:
            t_bloqueo = t_final
        r.update({
            'commit_sha': vista.get('headSha', ''), 'conclusion': vista.get('conclusion') or '',
            'duracion_total_s': segundos(fecha(vista.get('startedAt')), fecha(vista.get('updatedAt'))),
            't_bloqueo_s': t_bloqueo, 't_puerta_previa_s': t_previa, 't_puerta_final_s': t_final,
        })
    r['motivo_esperado_presente'] = motivo_presente(caso['clave'], final, previa)
    clave = re.compile(caso['clave'], re.I) if caso['clave'] else None
    for h in HERRAMIENTAS:
        resumenes = []
        for p in glob.glob(os.path.join(destino, '**', f'resumen-{h}.json'), recursive=True):
            try:
                with open(p) as f:
                    resumenes.append(json.load(f))
            except ValueError:
                pass
        if not resumenes:
            continue
        hallazgos = [x for res in resumenes for x in res.get('hallazgos', [])]
        r[f'{h}_estado'] = ','.join(sorted({res.get('estado', '') for res in resumenes}))
        r[f'{h}_hallazgos'] = len(hallazgos)
        r[f'{h}_duracion_s'] = round(sum(res.get('duracion_s') or 0 for res in resumenes), 2)
        if clave:
            r[f'{h}_detecta'] = any(clave.search(x['id']) or clave.search(x['regla']) for x in hallazgos)
    return r


def intento(caso, repeticion, n, args, ref, entradas):
    d = {'run': None, 'vista': None, 'destino': '', 'sha': '', 'final': None, 'previa': None,
         'causa': '', 'error': ''}
    try:
        d['run'] = lanzar(args.repo, ref, entradas)
        print(f"{caso['id']} rep {repeticion} intento {n}: ejecución {d['run']}", flush=True)
        esperar(args.repo, d['run'])
        d['destino'] = os.path.join(args.evidencias, f"{caso['id']}-{repeticion}-{d['run']}")
        d['sha'] = evidencias(args.repo, d['run'], d['destino'])
        d['vista'] = json.loads(gh('run', 'view', str(d['run']), '-R', args.repo, '--json',
                                   'conclusion,status,startedAt,updatedAt,headSha,jobs'))
        d['final'], d['previa'] = decisiones(d['destino'])
        d['causa'] = causa_fallo(d['vista'], d['final'], d['previa'], d['sha'], args.pipeline)
    except TimeoutError as e:
        d['causa'], d['error'] = 'tiempo-agotado', str(e)
    except (GhError, RuntimeError) as e:
        d['causa'], d['error'] = 'error-gh', str(e)[:300]
    return d


def anexar(ruta, columnas, filas):
    nuevo = not os.path.exists(ruta) or os.path.getsize(ruta) == 0
    with open(ruta, 'a', newline='') as f:
        w = csv.DictWriter(f, fieldnames=columnas, extrasaction='ignore')
        if nuevo:
            w.writeheader()
        w.writerows(filas)


def hechas(ruta, args):
    """Pares (caso, repeticion) ya escritos. Aborta si el CSV es de otra campaña."""
    if not os.path.exists(ruta):
        return set()
    esperado = {'semilla': str(args.semilla), 'modo': args.modo, 'pipeline': args.pipeline,
                'fecha_referencia': args.fecha, 'config': args.config}
    hechas_ = set()
    with open(ruta, newline='') as f:
        for r in csv.DictReader(f):
            for k, v in esperado.items():
                if r.get(k, '') != v:
                    sys.exit(f"{ruta} es de otra campaña ({k}={r.get(k)!r}, ahora {v!r}). Usa otra --salida.")
            hechas_.add((r['caso'], r['repeticion']))
    return hechas_


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--repo', required=True)
    p.add_argument('--catalogo', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), 'catalogo.csv'))
    p.add_argument('--casos', default='')
    p.add_argument('--repeticiones', type=int, default=1)
    p.add_argument('--pipeline', default='seguro', choices=['seguro', 'base'])
    p.add_argument('--modo', default='completo', choices=['operativo', 'completo'])
    p.add_argument('--fecha', default=FECHA_DEFECTO, type=fecha_iso,
                   help='fecha de referencia AAAA-MM-DD (defecto 2026-11-07); vacía = la del día')
    p.add_argument('--config', default='defecto',
                   help='etiqueta de la configuración medida (p. ej. defecto o sin-servicios); solo se registra')
    p.add_argument('--ref-base', default='develop')
    p.add_argument('--semilla', type=int, default=20261107)
    p.add_argument('--reintentos', type=int, default=2, help='reintentos por ejecución sin decisión')
    p.add_argument('--evidencias', default='evidencias')
    p.add_argument('--salida', default='resultados.csv')
    p.add_argument('--duraciones', default='duraciones.csv')
    p.add_argument('--reanudar', action='store_true', help='continúa una campaña interrumpida (mismo --salida)')
    args = p.parse_args()

    if not args.fecha:
        print('AVISO: --fecha vacía: se usa la del día y E01 y E04 darán un resultado distinto del esperado.')
    if args.pipeline == 'base':
        print('AVISO: base.yml no genera decisión; todas las filas saldrán sin-decision.')

    with open(args.catalogo) as f:
        catalogo = {c['id']: c for c in csv.DictReader(f)}
    ids = args.casos.split(',') if args.casos else list(catalogo)
    desconocidos = [i for i in ids if i not in catalogo]
    if desconocidos:
        sys.exit(f'casos que no están en el catálogo: {", ".join(desconocidos)}')
    if os.path.exists(args.salida) and not args.reanudar:
        sys.exit(f'{args.salida} ya existe: usa --reanudar para continuar o elige otra --salida.')

    plan = [(i, n) for i in ids for n in range(1, args.repeticiones + 1)]
    random.Random(args.semilla).shuffle(plan)
    ya = hechas(args.salida, args)
    pendientes = [(i, n) for i, n in plan if (i, str(n)) not in ya]
    print(f'{len(plan)} ejecuciones en el plan, {len(plan) - len(pendientes)} ya hechas.', flush=True)

    errores = 0
    for i, n in pendientes:
        caso = catalogo[i]
        ref = args.ref_base if caso['simular'] else f'caso/{i}'
        entradas = {'pipeline': args.pipeline, 'modo': args.modo, 'fecha-referencia': args.fecha,
                    'simular': caso['simular'] or 'ninguno'}
        previos = []
        for numero in range(1, args.reintentos + 2):
            d = intento(caso, n, numero, args, ref, entradas)
            if not d['causa'] or numero == args.reintentos + 1:
                break
            print(f"  causa {d['causa']}: se reintenta", flush=True)
            previos.append(d['run'] or '')
        r = fila(caso, n, args, ref, numero, [x for x in previos if x], d)
        anexar(args.salida, COLUMNAS, [r])
        if d['vista']:
            anexar(args.duraciones, COLUMNAS_DURACIONES, duraciones(i, n, d['run'], d['vista']))
        etiqueta = f" [{d['causa']}]" if d['causa'] else ''
        print(f"  decisión {r['decision']} (esperado {caso['esperado']}), {r['duracion_total_s']} s{etiqueta}",
              flush=True)
        errores += bool(d['causa'])

    print(f'Campaña terminada; {errores} ejecuciones con causa de fallo. Resultados en {args.salida}.')
    sys.exit(1 if errores else 0)


if __name__ == '__main__':
    main()