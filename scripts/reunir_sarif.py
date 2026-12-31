"""Copia los SARIF de evidencias/ a sarif/ y da a cada uno su propia categoría.

Code scanning rechaza varias ejecuciones con la misma categoría en un mismo envío.
"""
import glob
import json
import os

os.makedirs('sarif', exist_ok=True)
for ruta in glob.glob('evidencias/**/*.sarif', recursive=True):
    carpeta = os.path.dirname(ruta)

    # Imagen o carpeta analizada, tomada de un resumen de la misma etapa.
    objetivo = '.'
    resumenes = glob.glob(carpeta + '/resumen-*.json')
    if resumenes:
        with open(resumenes[0]) as f:
            objetivo = json.load(f)['objetivo']

    with open(ruta) as f:
        sarif = json.load(f)
    for i, run in enumerate(sarif.get('runs', [])):
        herramienta = run['tool']['driver']['name'].lower().replace(' ', '-')
        run['automationDetails'] = {'id': f'{herramienta}/{objetivo}/{i}/'}

    destino = f'sarif/{os.path.basename(carpeta)}-{os.path.basename(ruta)}'
    with open(destino, 'w') as f:
        json.dump(sarif, f)
    print(destino)
