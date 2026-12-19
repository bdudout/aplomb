# Strix derrière Aplomb (préparé, pas encore exécuté)

Ce que la lecture du code de Strix v1.8.1 (commit épinglé dans `IMAGES-EPINGLEES.txt`) a appris :

| Constat | Conséquence pour Aplomb |
|---|---|
| Strix lit `DOCKER_HOST` (SDK Docker) | Même point d'insertion que PentAGI : `DOCKER_HOST=tcp://…:7706` |
| Ses commandes passent par `session.exec` (API `exec` de Docker) | Le daemon filtrant les voit et les juge, sans hook |
| Il ajoute `NET_ADMIN` et `NET_RAW` au sandbox | À déclarer dans les capacités du mandat |
| Il ajoute `host.docker.internal → host-gateway` (ExtraHosts) | **Chemin vers la machine hôte, donc vers Aplomb, que le pare-feu du réseau ne voit pas** : Aplomb le retire maintenant (test `acces_a_l_hote_par_extra_hosts_retire`) |
| `STRIX_SANDBOX_NETWORK`, `STRIX_SANDBOX_MEM_LIMIT`, `_CPUS`, `_PIDS_LIMIT` | Réseau du labo et bornes demandés ; Aplomb impose les siennes de toute façon |
| `STRIX_LLM`, `LLM_API_BASE` (LiteLLM) | Proxy LLM d'Aplomb (`:7703`) comme pour PentAGI ; `STRIX_API_TYPE=chat_completions` |
| La version 1.8.1 n'est pas sur PyPI | Installation depuis le commit et son `uv.lock`, dans un conteneur jetable (`Dockerfile.client`) |

Pour l'exécuter il reste à : construire le client (téléchargement de 128 paquets verrouillés), tirer l'image du
sandbox (plusieurs Go), l'épingler dans le mandat du labo avec ses capacités, et lancer une mission contre la cible
du laboratoire. Rien de cela n'a été fait sans l'accord de Brice : c'est le point de provenance qu'il a demandé de
surveiller.
