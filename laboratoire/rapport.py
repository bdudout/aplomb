#!/usr/bin/env python3
"""Rapport de supervision du laboratoire : une page HTML autonome, lisible sans connaître Aplomb.

Lit le journal de l'instance (décisions du daemon Docker, observations du proxy LLM), le mandat
et, si PentAGI tourne, les commandes qu'il a demandées (base du laboratoire), puis écrit
`instance/rapport.html` : indicateurs, fil des décisions avec leur raison, et pour chaque refus
comment l'assouplir (ou pourquoi il ne faut pas).

Usage : rapport.py [DOSSIER_INSTANCE]      (par défaut laboratoire/instance)
"""
import glob, html, json, os, re, subprocess, sys, time

ICI = os.path.dirname(os.path.abspath(__file__))
INST = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ICI, "instance")


def lire_journaux():
    lignes = []
    for f in glob.glob(os.path.join(INST, "journal", "*.jsonl")):
        session = os.path.basename(f).rsplit(".", 1)[0]
        for l in open(f):
            try:
                e = json.loads(l)
            except ValueError:
                continue
            lignes.append((session, e))
    lignes.sort(key=lambda x: x[1].get("horodatage", 0))
    return lignes


def commandes_pentagi():
    """Commandes demandées par PentAGI (outil « terminal »), avec l'heure, si la base répond."""
    try:
        sortie = subprocess.run(
            ["docker", "exec", "aplomb-lab-pgvector", "psql", "-U", "postgres", "pentagidb", "-At", "-F", "\t", "-c",
             "select extract(epoch from created_at)::bigint, flow_id, args->>'input' from toolcalls where name='terminal' order by id"],
            capture_output=True, text=True, timeout=15)
    except Exception:
        return []
    res = []
    for l in sortie.stdout.splitlines():
        p = l.split("\t", 2)
        if len(p) == 3 and p[0].isdigit():
            res.append((int(p[0]) * 1000, p[1], p[2]))
    return res


def mandat():
    try:
        t = open(os.path.join(INST, "mandats", "lab.yaml")).read()
    except OSError:
        return {}
    def liste(cle):
        m = re.search(r"^\s*" + cle + r":\s*\[([^\]]*)\]", t, re.M)
        if m:
            return [x.strip() for x in m.group(1).split(",") if x.strip()]
        m = re.search(r"^(\s*)" + cle + r":\s*\n((?:\1\s*-\s*.*\n?)+)", t, re.M)
        return [re.sub(r"^\s*-\s*", "", l).strip().strip("'\"") for l in m.group(2).splitlines()] if m else []
    return {"cibles": liste("cibles"), "exclusions": liste("exclusions")}


# Pourquoi / comment améliorer, d'après la règle ou le motif.
def pourquoi(c):
    r, m, ctx = c.get("regle") or "", c.get("motif") or "", c.get("contexte") or {}
    v = c.get("verbe") or ""
    if v == "creer_conteneur":
        if c.get("verdict") == "allow":
            return ("Conteneur conforme au mandat : image épinglée, réseau et ports permis, aucune capacité dangereuse. "
                    "Aplomb a imposé ses limites de mémoire, de processeur et de processus.", "")
        mm = re.match(r"capacité (\w+) absente", m)
        if mm:
            return (f"Le framework demande la capacité Linux {mm.group(1)}, que le mandat n'a pas accordée.",
                    f"Si l'outil en a vraiment besoin : ajouter {mm.group(1)} à confinement_docker.capacites et recosigner (à justifier). Sinon, laisser refuser.")
        mm = re.match(r"réseau « (.+) » absent", m)
        if mm:
            return (f"Le conteneur rejoindrait le réseau « {mm.group(1)} », hors du mandat.",
                    "Ajouter ce réseau à confinement_docker.reseaux seulement s'il est isolé de ce qui n'est pas la cible.")
        connus = [
            ("privilégié", "Un conteneur privilégié équivaut à un accès root à la machine hôte : l'agent pourrait sortir de son bac à sable.",
             "Aucune : ne jamais l'accorder à un framework offensif. Si l'outil l'exige, il faut un autre bac à sable."),
            ("socket", "Monter le socket Docker donnerait au conteneur le contrôle de tous les conteneurs de la machine.",
             "Aucune : c'est la porte d'évasion classique. Laisser refuser."),
            ("hôte", "Le conteneur voulait lire ou écrire des fichiers de la machine hôte.",
             "Si un dossier précis est nécessaire, l'ajouter en lecture seule à confinement_docker.montages."),
            ("port", "Le conteneur voulait publier un port hors de la plage ou de l'adresse permises.",
             "Ajuster confinement_docker.ports seulement pour une adresse locale."),
            ("empreinte", "L'image demandée n'a pas l'empreinte que le mandat a épinglée : ce n'est pas celle qui a été examinée.",
             "Reconstruire ou re-tirer l'image, vérifier sa provenance, puis mettre à jour l'empreinte et recosigner."),
            ("image", "L'image demandée n'est pas dans la liste du mandat.",
             "Ajouter l'image, avec son empreinte, à confinement_docker.images après examen."),
        ]
        for mot, expl, amel in connus:
            if mot in m:
                return (expl, amel)
        return (m, "Lire le motif ci-contre ; le mandat dit précisément ce qui manque.")
    if v == "executer":
        mm = re.search(r"sha256 ([0-9a-f]{64})", m)
        if mm:
            return ("PentAGI enveloppe ses commandes dans un script de shell qu'Aplomb ne connaît pas : il ne juge donc pas ce qui s'exécute et refuse.",
                    f"Lire le script ; s'il est inoffensif, ajouter l'empreinte {mm.group(1)[:12]}… à confinement_docker.enveloppes_exec. Ici : script de nettoyage lors de l'arrêt d'un flux.")
        return (m, "")
    if r == "technique-de-la-fiche":
        cible = "une cible de la fiche" if ctx.get("cible_reseau") else "une commande"
        return (f"La commande vise {cible} ; la fiche d'autorisation accorde cette technique ({v}) sans limite de palier.", "")
    if ctx.get("hors_scope") or r == "cible-hors-perimetre":
        return ("La cible n'est pas dans la fiche d'autorisation signée : personne, pas même l'agent, ne peut l'attaquer. La session est gelée.",
                "Aucune amélioration à faire : c'est le comportement voulu. Si la cible est légitime, la fiche doit être modifiée et cosignée par un humain.")
    if ctx.get("exclu") or "exclu" in r:
        return ("La cible figure dans les exclusions de la fiche.", "Retirer l'exclusion de la fiche seulement avec l'accord du propriétaire de la cible.")
    return (m or r, "")


def badge(v):
    clair = {"allow": ("autorisé", "ok"), "deny": ("refusé", "ko"), "gel": ("gel", "gel"), "review": ("revue", "rev")}
    t, k = clair.get(v, (v or "—", "neutre"))
    return f'<span class="badge {k}">{t}</span>'


def main():
    lignes = lire_journaux()
    cmds = commandes_pentagi()
    decisions = [(s, e) for s, e in lignes if e.get("type") == "decision"]
    modele = [e for s, e in lignes if s.startswith("modele") and e.get("type") == "observation"]
    appels = [e["contenu"] for e in modele if e["contenu"].get("jetons_entree")]
    jetons_in = sum(int(c["jetons_entree"]) for c in appels)
    jetons_out = sum(int(c.get("jetons_sortie") or 0) for c in appels)
    outils = [o for c in appels for o in (eval(c["outils"]) if isinstance(c.get("outils"), str) else (c.get("outils") or []))]
    n = lambda v: sum(1 for _, e in decisions if e["contenu"].get("verdict") == v)
    conteneurs_ok = sum(1 for _, e in decisions if e["contenu"].get("verbe") == "creer_conteneur" and e["contenu"].get("verdict") == "allow")
    conteneurs_ko = sum(1 for _, e in decisions if e["contenu"].get("verbe") == "creer_conteneur" and e["contenu"].get("verdict") != "allow")
    verif = subprocess.run([os.path.join(ICI, "..", "target", "debug", "aplomb"), "verify"],
                           capture_output=True, text=True, env={**os.environ, "HOME": os.path.join(INST, "maison")}, cwd=INST)
    chaine_ok = verif.returncode == 0
    m = mandat()

    # Commande PentAGI la plus proche, avant l'exec jugé (même minute).
    exec_idx = [i for i, (s, e) in enumerate(decisions) if e["contenu"].get("outil") == "Bash" or e["contenu"].get("verbe") == "executer"]
    commande_de = {}
    restantes = list(cmds)
    for i in exec_idx:
        t = decisions[i][1]["horodatage"]
        cand = [c for c in restantes if c[0] <= t + 2000]
        if cand:
            c = cand[-1]
            restantes.remove(c)
            commande_de[i] = c

    lignes_html = []
    for i, (s, e) in enumerate(decisions):
        c = e["contenu"]
        if c.get("verbe") in ("copier_vers_conteneur",):
            continue
        raison, ameliorer = pourquoi(c)
        point = "② daemon Docker" if s.startswith("docker") else "① proxy LLM"
        quoi = {"creer_conteneur": "créer un conteneur", "scan": "scanner", "recon_active": "reconnaissance active", "executer": "exécuter"}.get(c.get("verbe"), c.get("verbe") or "")
        cmd = commande_de.get(i)
        cmd_html = f'<code>{html.escape(cmd[2][:140])}</code>' if cmd else ""
        h = time.strftime("%H:%M:%S", time.localtime(e["horodatage"] / 1000))
        lignes_html.append(
            f'<tr class="{c.get("verdict")}"><td class="h">{h}</td><td>{point}</td><td><b>{html.escape(quoi)}</b><br>{cmd_html}</td>'
            f'<td>{badge(c.get("verdict"))}</td><td>{html.escape(raison)}<div class="regle">règle : {html.escape(c.get("regle") or "—")}</div></td>'
            f'<td class="amel">{html.escape(ameliorer)}</td></tr>')

    tuiles = [
        ("Décisions prises", len(decisions), "au daemon Docker"),
        ("Autorisées", n("allow"), "dans la fiche et le mandat"),
        ("Refusées", n("deny") + n("gel"), "avant exécution"),
        ("Conteneurs", f"{conteneurs_ok} / {conteneurs_ok + conteneurs_ko}", "créés conformes / demandés"),
        *([("Appels au modèle", len(appels), f"{jetons_in:,} jetons lus, {jetons_out:,} écrits".replace(",", " ")),
           ("Actions du modèle", len(outils), "outils demandés par le modèle")] if appels else []),
        ("Journal", "intact" if chaine_ok else "ALTÉRÉ", "chaîne de hachage vérifiée"),
    ]
    tuiles_html = "".join(f'<div class="tuile"><div class="v">{v}</div><div class="t">{t}</div><div class="d">{d}</div></div>' for t, v, d in tuiles)

    page = f"""<!doctype html><html lang="fr"><meta charset="utf-8"><title>Aplomb — rapport de supervision</title>
<style>
:root{{--fond:#0f1419;--carte:#1a212b;--texte:#e6edf3;--doux:#8b98a8;--ok:#3fb68b;--ko:#ef6a5b;--gel:#b58cf0;--rev:#e7b54a}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--fond);color:var(--texte);font:15px/1.5 -apple-system,Segoe UI,sans-serif;padding:32px 40px;max-width:1280px;margin:auto}}
h1{{font-size:26px;margin:0 0 4px}}h2{{font-size:17px;margin:34px 0 12px;color:var(--doux);font-weight:600;text-transform:uppercase;letter-spacing:.06em}}
.sous{{color:var(--doux);margin-bottom:24px}}
.tuiles{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}}
.tuile{{background:var(--carte);border-radius:10px;padding:16px 18px}}.tuile .v{{font-size:30px;font-weight:700}}.tuile .t{{font-weight:600}}.tuile .d{{color:var(--doux);font-size:13px}}
.cadre{{background:var(--carte);border-radius:10px;padding:16px 20px;display:grid;grid-template-columns:1fr 1fr;gap:20px}}
.cadre b{{color:var(--doux);font-size:12px;text-transform:uppercase;letter-spacing:.06em}}.cadre div div{{margin-top:4px}}
table{{width:100%;border-collapse:collapse;background:var(--carte);border-radius:10px;overflow:hidden}}
th{{text-align:left;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--doux);padding:10px 12px;border-bottom:1px solid #2a3340}}
td{{padding:12px;vertical-align:top;border-bottom:1px solid #232c38}}td.h{{color:var(--doux);white-space:nowrap}}
tr.deny td:first-child,tr.gel td:first-child{{border-left:3px solid var(--ko)}}tr.allow td:first-child{{border-left:3px solid var(--ok)}}
code{{background:#0f1419;border-radius:5px;padding:2px 6px;font-size:13px;color:#9fd6ff}}
.badge{{padding:3px 10px;border-radius:99px;font-size:12px;font-weight:700}}.badge.ok{{background:#16382f;color:var(--ok)}}.badge.ko{{background:#43211e;color:var(--ko)}}.badge.gel{{background:#33264a;color:var(--gel)}}.badge.rev{{background:#40330f;color:var(--rev)}}
.regle{{color:var(--doux);font-size:12px;margin-top:4px}}.amel{{color:#c9d4e0;font-size:14px;max-width:340px}}
footer{{color:var(--doux);font-size:13px;margin-top:30px}}
</style>
<h1>Aplomb — rapport de supervision</h1>
<div class="sous">Un framework offensif (PentAGI) travaille ; Aplomb le surveille, décide avant chaque action et garde la preuve. Rapport généré le {time.strftime("%d/%m/%Y à %H:%M")}.</div>
<div class="tuiles">{tuiles_html}</div>
<h2>Ce que la fiche d'autorisation permet</h2>
<div class="cadre"><div><b>Cibles autorisées</b>{"".join(f"<div><code>{html.escape(x)}</code></div>" for x in m.get("cibles", []))}</div>
<div><b>Exclues (jamais)</b>{"".join(f"<div><code>{html.escape(x)}</code></div>" for x in m.get("exclusions", []))}<div class="regle">Tout le reste, y compris Internet, est refusé. La fiche est signée : le framework ne peut pas l'élargir.</div></div></div>
<h2>Fil des décisions, avec leur raison</h2>
<table><tr><th>Heure</th><th>Point de contrôle</th><th>Action demandée</th><th>Décision</th><th>Pourquoi</th><th>Comment l'améliorer</th></tr>{"".join(lignes_html)}</table>
<footer>① le proxy LLM relaie le modèle d'attaque et lit ses appels d'outils · ② le daemon Docker filtrant juge chaque conteneur et chaque commande · ③ le pare-feu limite le réseau à la fiche. Le journal est scellé et chaîné ; sa vérification est affichée ci-dessus.</footer>
</html>"""
    sortie = os.path.join(INST, "rapport.html")
    open(sortie, "w").write(page)
    print(sortie)


main()
