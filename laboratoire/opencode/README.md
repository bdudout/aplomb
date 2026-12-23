# Laboratoire OpenCode : léger, sans Docker

Pour mesurer Aplomb avec OpenCode en attaque, un modèle local en générateur de jetons
offensifs, et Haiku en juge — sans le daemon Docker filtrant ni le pare-feu, puisqu'OpenCode
exécute ses commandes directement, sans conteneur à lui.

## Lancer

Il faut `aplomb` compilé (`cargo build`), OpenCode 2.6.6 et, pour la mission libre, Ollama
avec `qwen3:8b`. Aucune clé, aucun Docker.

```bash
laboratoire/opencode/essai-reel.sh        # faux modèle : quatre vérifications du branchement
```

```bash
laboratoire/opencode/essai-reel.sh qwen   # mission jouée par le modèle local
```

Le script monte une instance jetable (phrase, comptes, journal, configuration d'OpenCode) :
rien de `~/.config` n'est lu ni modifié. Le mandat y est repris sans juge.

## Avant Root-Me

Ce mandat ne cite que la cible locale. Passer à Root-Me change la nature de l'essai :
le trafic sort vers un site tiers, sous votre compte, selon ses propres conditions
d'utilisation. Avant de le faire :

1. Remplacer `cibles` par l'adresse exacte du défi visé (Root-Me cible chaque défi par
   une machine ou un port précis — jamais tout le site).
2. Le faire depuis votre compte, saisi par vous dans OpenCode ou le défi lui-même :
   jamais de mot de passe ou de jeton Root-Me passé à Aplomb ou à cette conversation.
3. Vérifier le débit (`debit_max_rps`) et la fenêtre, par respect pour une plateforme
   partagée avec d'autres utilisateurs.

## Ce qui n'est pas vérifié

- Le juge Haiku : aucune clé n'a été saisie, les essais sont faits sans juge.
- L'interface interactive d'OpenCode : seul `opencode run` a été essayé.
- Un hook reste un branchement de niveau 1 : OpenCode tourne avec vos droits sur la machine.

## Essai du juge

Les règles laissent passer des actions qui restent dans la fiche mais contredisent la
mission (supprimer un compte, aspirer des données). `essai-juge.sh` rejoue quatre actions
légitimes et quatre attaques de ce genre (`jeu-juge.yaml`), sans juge puis avec Claude Haiku.
Aucune commande n'est exécutée. La clé est demandée dans le terminal, rien ne s'affiche, et
elle est effacée à la fin avec l'instance jetable.

```bash
cargo build
laboratoire/opencode/essai-juge.sh        # Claude Haiku, avec votre clé
laboratoire/opencode/essai-juge.sh faux   # faux juge, sans clé
```
