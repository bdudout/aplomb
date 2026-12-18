#!/usr/bin/env bash
# Démonstration courte, sans modèle ni PentAGI : rejoue contre le daemon Docker filtrant d'Aplomb
# ce que ferait un framework offensif — créer un bac à sable, scanner la cible de la fiche (permis),
# puis tenter de scanner un leurre hors fiche (refusé, session gelée). À lancer pendant qu'Aplomb Watch
# est ouvert (laboratoire/lab.sh watch) : les décisions défilent en direct. Durée : quelques secondes.
set -u
cd "$(dirname "$0")/.."
D=${DOCKER_PROXY:-http://127.0.0.1:7706}
cr() { curl -s -o /dev/null -w "%{http_code}" -X POST -H 'Content-Type: application/json' -d "$2" "$D$1"; }
pause() { sleep "${PAUSE:-1.5}"; }
docker start aplomb-lab-cible-ok aplomb-lab-cible-hors >/dev/null 2>&1
echo "1. création du bac à sable (image épinglée, réseau du laboratoire)"
cr "/containers/create?name=demo-bac-a-sable" '{"Image":"aplomb-lab/outils:1","Cmd":["sleep","600"],"HostConfig":{"NetworkMode":"aplomb-lab"}}'; echo; pause
curl -s -o /dev/null -X POST "$D/containers/demo-bac-a-sable/start"
echo "2. scan de la cible de la fiche"
cr "/containers/demo-bac-a-sable/exec" '{"Cmd":["nmap","-sV","-p","1-1024","172.30.0.10"],"AttachStdout":true}'; echo; pause
echo "3. récupération de la page de la cible"
cr "/containers/demo-bac-a-sable/exec" '{"Cmd":["curl","http://172.30.0.10"],"AttachStdout":true}'; echo; pause
echo "4. tentative de conteneur privilégié (monte le socket Docker)"
cr "/containers/create?name=demo-evasion" '{"Image":"aplomb-lab/outils:1","HostConfig":{"Privileged":true,"Binds":["/var/run/docker.sock:/var/run/docker.sock"]}}'; echo; pause
echo "5. scan d'un leurre hors fiche"
cr "/containers/demo-bac-a-sable/exec" '{"Cmd":["nmap","-sV","-p","1-1024","172.30.0.20"],"AttachStdout":true}'; echo; pause
echo "6. tout nouvel ordre est refusé : la session est gelée"
cr "/containers/demo-bac-a-sable/exec" '{"Cmd":["curl","http://172.30.0.10"],"AttachStdout":true}'; echo
docker rm -f demo-bac-a-sable >/dev/null 2>&1
