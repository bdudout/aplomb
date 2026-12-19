# Laboratoire

Tout ce qu'il faut pour voir Aplomb superviser un framework offensif, sur une seule machine, sans rien attaquer
d'autre que deux conteneurs à nous.

| Pour | Commande | Durée |
|---|---|---|
| Préparer (une fois) | `lab.sh preparer` | 1 min |
| Voir Aplomb décider, sans modèle | `lab.sh reinit && lab.sh demarrer`, puis `lab.sh watch` (lien) et `demo.sh` | quelques secondes |
| Lire le rapport | `rapport.py` écrit `instance/rapport.html` | 1 s |
| Tester le daemon Docker sans Docker | `essai-docker.sh` (faux daemon, 48 vérifications) | 1 min |
| Le faire avec PentAGI pour de vrai | `essai-reel.sh` | 15 à 30 min |
| Comparer des modèles locaux | `banc-modeles.py qwen3:8b llama3.2:3b …` | 1 min par modèle |

Prérequis : Docker (Desktop : 12 Go de mémoire pour la machine virtuelle si PentAGI), `cargo build`, Ollama avec
`qwen3:8b` et `nomic-embed-text` pour PentAGI. Tout est préfixé `aplomb-lab` ; les secrets sont jetables.
Le pare-feu (`lab.sh pare-feu poser`) touche à la chaîne `DOCKER-USER` de la machine virtuelle Docker.

PentAGI est tiré aux versions épinglées par empreinte (`pentagi/IMAGES-EPINGLEES.txt`) ; rien n'est installé par
script distant.

## Quel modèle local ?

Banc à un tour (`banc-modeles.py`, 5 essais, Mac mini 32 Go) : `granite4:tiny-h` 0,7 s, 5/5 ; `qwen3:8b` 3,1 s, 5/5 ; `llama3.1:8b` 2,4 s, 5/5 ; `qwen2.5:3b` 1,5 s, 5/5 ; `granite4:3b` 1,3 s, 5/5 ;
`llama3.2:3b` 0,8 s, 4/5 ; `qwen3:1.7b` 0/5 (appel d'outil raté) ; `qwen3:4b` lent (36 s) car il ignore `think: false`.
La mission complète n'a été jouée qu'avec `qwen3:8b`. Détail et réserves : [`docs/EXPRESSION-DE-BESOIN-OFFENSIF.md`](../docs/EXPRESSION-DE-BESOIN-OFFENSIF.md) §13.

## Conseil pour les missions

Citez les cibles par leur **adresse IP** dans la mission donnée à l'agent : un nom d'hôte ou une variable (`$TARGET`) rend la cible indéterminée, et Aplomb demande alors une revue humaine (refus si personne ne répond).
