#!/usr/bin/env python3
"""Lit le journal de l'instance du laboratoire : une ligne par décision ou observation.
Usage : lire-journal.py [DOSSIER_JOURNAL] [--depuis N]"""
import glob, json, sys, os
d = next((a for a in sys.argv[1:] if not a.startswith('--')), os.path.join(os.path.dirname(__file__), 'instance', 'journal'))
depuis = int(sys.argv[sys.argv.index('--depuis') + 1]) if '--depuis' in sys.argv else 0
lignes = []
for f in glob.glob(os.path.join(d, '*.jsonl')):
    for l in open(f):
        e = json.loads(l)
        c = e.get('contenu') or {}
        if not isinstance(c, dict) or e.get('type') not in ('decision', 'observation'):
            continue
        lignes.append((e.get('horodatage', 0), os.path.basename(f).split('-')[0], e.get('type'), c))
for t, sess, typ, c in sorted(lignes, key=lambda x: x[0])[depuis:]:
    v = c.get('verdict') or ''
    marque = {'allow': 'ok   ', 'deny': 'REFUS', 'gel': 'GEL  ', 'review': 'REVUE'}.get(v, '     ')
    print(f"{marque} {sess:8} {str(c.get('verbe') or c.get('outil') or ''):18} {str(c.get('ressource') or '')[:60]:60} {str(c.get('motif') or '')[:90]}")
