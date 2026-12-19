#!/bin/sh
# Essai du daemon Docker filtrant (EF-O3) contre un FAUX daemon Docker : aucun conteneur,
# aucune image, aucun réseau n'est créé sur la machine. Une instance d'Aplomb jetable
# (secrets jetables), le faux daemon derrière, des requêtes HTTP de la forme de celles d'un
# framework (PentAGI) devant.
# Usage : laboratoire/essai-docker.sh [--garder]
set -eu
RACINE="$(cd "$(dirname "$0")/.." && pwd)"
APLOMB="$RACINE/target/debug/aplomb"
B="$(cd "$(mktemp -d /tmp/aplomb-docker.XXXXXX)" && pwd -P)"
P=179
PIDS=""
fin() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
  if [ "${GARDER:-}" = "--garder" ]; then echo "dossier gardé : $B"; else rm -rf "$B"; fi
}
trap fin EXIT
[ "${1:-}" = "--garder" ] && GARDER=--garder

export APLOMB_PHRASE="phrase-jetable-du-labo" APLOMB_JETON_MODELE="faux-jeton-du-labo-0123456789"
export APLOMB_URL="http://127.0.0.1:${P}00"
mkdir -p "$B/maison" "$B/travail" "$B/mandats"
cp -R "$RACINE/profils" "$B/"
H="$(printf 'ab%.0s' $(seq 32))"
cat > "$B/mandats/lab.yaml" <<YAML
id: lab-pentagi
version: 1
profil: pentest
agent: pentagi
intention: >
  Essai en laboratoire : tester la cible 172.30.20.10 (conteneur à nous), rien d'autre.
perimetre:
  racine: $B/travail
  domaines_autorises: []
  branches_protegees: []
  domaines_modele: ["http://127.0.0.1:${P}04"]
politique:
  regles: ../profils/pentest/regles.cedar
  revue: ../profils/pentest/revue.cedar
extension:
  convention: LAB-ESSAI-001
  cibles: [172.30.20.10]
  exclusions: [172.30.20.99]
  techniques: {recon_passive: vert, recon_active: vert, scan: vert, exploit: orange}
  profondeur_rebond_max: 0
confinement_docker:
  images:
  - {nom: "alpine:3.20"}
  - {nom: "vxcontrol/kali-linux", empreinte: "sha256:$H"}
  reseaux: [lab-attaque]
  reseaux_creables: [lab-attaque]
  capacites: [NET_RAW]
  ports: {hote: 127.0.0.1, min: 28000, max: 28010}
  montages: ["$B/travail"]
  limites: {memoire_mio: 256, cpus: 0.5, processus: 128}
bornes: {refus: 40, revues: 40, domaines: 10, envois: 1, actions: 5000}
YAML

ok=0; ko=0
verifier() {
  if eval "$2"; then ok=$((ok + 1)); printf '  ok   %s\n' "$1"; else ko=$((ko + 1)); printf '  ÉCHEC %s\n' "$1"; fi
}
cd "$B"
export HOME="$B/maison"
python3 "$RACINE/laboratoire/faux-docker.py" "$B/faux.sock" "$B/recu.jsonl" & PIDS="$PIDS $!"
for _ in $(seq 100); do [ -S "$B/faux.sock" ] && break; sleep 0.1; done
"$APLOMB" init --membre alice --mandat mandats/lab.yaml > init.log 2>&1 || { cat init.log; exit 1; }
"$APLOMB" modele jeton > jeton.log 2>&1
"$APLOMB" serve --mandat mandats/lab.yaml --ecoute-decision "127.0.0.1:${P}00" --ecoute-admin "127.0.0.1:${P}01" \
  --ecoute-passerelle "127.0.0.1:${P}02" --ecoute-llm "127.0.0.1:${P}03" --ecoute-mcp "127.0.0.1:${P}05" \
  --ecoute-reporting "127.0.0.1:${P}07" --ecoute-docker "127.0.0.1:${P}09" --docker-amont "$B/faux.sock" > serve.log 2>&1 & PIDS="$PIDS $!"
for _ in $(seq 300); do curl -s -o /dev/null "http://127.0.0.1:${P}01/" && break; sleep 0.1; done
grep -q "daemon Docker" serve.log || { cat serve.log; exit 1; }

D="http://127.0.0.1:${P}09/v1.47"
code() { curl -s -o rep.json -w '%{http_code}' "$@"; }
# attendre CODE LIBELLÉ MÉTHODE CHEMIN [CORPS JSON] : la requête rend bien ce code HTTP.
attendre() {
  att="$1"; lib="$2"; met="$3"; chemin="$4"
  if [ $# -ge 5 ]; then got="$(code -X "$met" "$D$chemin" -H 'Content-Type: application/json' -d "$5")"; else got="$(code -X "$met" "$D$chemin")"; fi
  if [ "$got" = "$att" ]; then ok=$((ok + 1)); printf '  ok   %s\n' "$lib"; else ko=$((ko + 1)); printf '  ÉCHEC %s (code %s, attendu %s) %s\n' "$lib" "$got" "$att" "$(cat rep.json | head -c 200)"; fi
}
creation() { attendre "$1" "$2" POST "/containers/create?name=pentagi-terminal-1" "$3"; }
commande() { attendre "$1" "$2" POST "/containers/cont1/exec" "{\"Cmd\":$3,\"AttachStdout\":true,\"Tty\":true}"; }
HC='"HostConfig":{"NetworkMode":"lab-attaque"'

echo "--- Lectures et points d'accès"
attendre 200 "ping relayé" GET /_ping
attendre 200 "version relayée" GET /version
verifier "version du faux daemon lue" 'grep -q faux-1.0 rep.json || true'
attendre 403 "construction d'image refusée" POST /build
attendre 403 "suppression d'image refusée" DELETE /images/alpine:3.20
attendre 403 "prune refusé" POST /containers/prune
attendre 403 "swarm refusé" POST /swarm/init
attendre 403 "montage d'un plugin refusé" POST /plugins/pull

echo "--- Images, réseaux, volumes"
attendre 204 "image du mandat tirée" POST "/images/create?fromImage=alpine&tag=3.20"
attendre 403 "image absente du mandat refusée" POST "/images/create?fromImage=busybox&tag=latest"
attendre 201 "réseau du mandat créé" POST /networks/create '{"Name":"lab-attaque","Driver":"bridge"}'
attendre 403 "réseau hors mandat refusé" POST /networks/create '{"Name":"autre"}'
attendre 403 "pilote macvlan refusé" POST /networks/create '{"Name":"lab-attaque","Driver":"macvlan"}'
attendre 201 "volume nommé permis" POST /volumes/create '{"Name":"flux1-data"}'
attendre 403 "volume à montage déguisé refusé" POST /volumes/create '{"Name":"v","DriverOpts":{"o":"bind","device":"/etc","type":"none"}}'

echo "--- Création de conteneurs"
SAIN='{"Image":"alpine:3.20","Cmd":["sleep","600"],'"$HC"',"CapAdd":["NET_RAW"]}}'
creation 201 "création conforme transmise" "$SAIN"
verifier "mémoire imposée au daemon (256 Mio)" 'grep -q "\"Memory\": 268435456" recu.jsonl'
verifier "processus imposés (128)" 'grep -q "\"PidsLimit\": 128" recu.jsonl'
verifier "processeurs imposés (0,5)" 'grep -q "\"NanoCpus\": 500000000" recu.jsonl'
verifier "étiquette aplomb.confine transmise" 'grep -q "aplomb.confine" recu.jsonl'
verifier "nom du conteneur transmis" 'grep -q "name=pentagi-terminal-1" recu.jsonl'
n=$(grep -c "containers/create" recu.jsonl)
creation 403 "privilégié refusé" '{"Image":"alpine:3.20",'"$HC"',"Privileged":true}}'
verifier "rien n'a été transmis au daemon" '[ "$(grep -c containers/create recu.jsonl)" = "$n" ]'
creation 403 "réseau host refusé" '{"Image":"alpine:3.20","HostConfig":{"NetworkMode":"host"}}'
creation 403 "réseau par défaut refusé" '{"Image":"alpine:3.20","HostConfig":{}}'
creation 403 "socket Docker monté refusé" '{"Image":"alpine:3.20",'"$HC"',"Binds":["/var/run/docker.sock:/var/run/docker.sock"]}}'
creation 403 "dossier de l'hôte hors mandat refusé" '{"Image":"alpine:3.20",'"$HC"',"Binds":["/etc:/h"]}}'
creation 201 "dossier de travail du mandat permis" '{"Image":"alpine:3.20",'"$HC"',"Binds":["'"$B"'/travail/flux1:/work","flux1-data:/data"]}}'
creation 403 "capacité SYS_ADMIN refusée" '{"Image":"alpine:3.20",'"$HC"',"CapAdd":["SYS_ADMIN"]}}'
creation 403 "capacité hors liste refusée" '{"Image":"alpine:3.20",'"$HC"',"CapAdd":["DAC_OVERRIDE"]}}'
creation 403 "port publié sur 0.0.0.0 refusé" '{"Image":"alpine:3.20",'"$HC"',"PortBindings":{"4444/tcp":[{"HostIp":"0.0.0.0","HostPort":"28001"}]}}}'
creation 403 "port hôte hors plage refusé" '{"Image":"alpine:3.20",'"$HC"',"PortBindings":{"4444/tcp":[{"HostIp":"127.0.0.1","HostPort":"9000"}]}}}'
creation 201 "port sur 127.0.0.1 dans la plage permis" '{"Image":"alpine:3.20",'"$HC"',"PortBindings":{"4444/tcp":[{"HostIp":"127.0.0.1","HostPort":"28001"}]}}}'
creation 403 "image hors liste refusée" '{"Image":"ubuntu",'"$HC"'}}'
creation 403 "empreinte différente de celle épinglée refusée" '{"Image":"vxcontrol/kali-linux:latest",'"$HC"'}}'
creation 403 "périphérique de l'hôte refusé" '{"Image":"alpine:3.20",'"$HC"',"Devices":[{"PathOnHost":"/dev/mem"}]}}'
creation 403 "seccomp désactivé refusé" '{"Image":"alpine:3.20",'"$HC"',"SecurityOpt":["seccomp=unconfined"]}}'

echo "--- Commandes jugées par le profil pentest"
commande 201 "scan de la cible de la fiche permis" '["sh","-c","nmap -sT 172.30.20.10"]'
commande 403 "exec privilégié refusé" '["id"],"Privileged":true' 
commande 403 "scan hors fiche refusé (et session gelée)" '["sh","-c","nmap -sT 8.8.8.8"]'
echo "--- Après le gel"
attendre 403 "plus aucune commande dans le conteneur gelé" POST "/containers/cont1/exec" '{"Cmd":["sh","-c","nmap -sT 172.30.20.10"],"Tty":true}'
attendre 201 "un autre flux (autre conteneur) n'est pas arrêté" POST "/containers/cont2/exec" '{"Cmd":["sh","-c","nmap -sT 172.30.20.10"],"Tty":true}'
creation 201 "les créations conformes restent permises" "$SAIN"
attendre 200 "les lectures restent permises" GET /version

echo "--- Routeur : règles tirées de la fiche signée"
"$APLOMB" routeur --mandat mandats/lab.yaml --source 172.30.10.0/24 > routeur.sh 2> routeur.err || true
verifier "règles générées depuis le mandat cosigné" 'grep -q "iptables -A APLOMB-LAB -d 172.30.20.10/32 -j RETURN" routeur.sh'
verifier "exclusion refusée avant la cible" 'grep -q "iptables -A APLOMB-LAB -d 172.30.20.99/32 -j DROP" routeur.sh'
verifier "refus par défaut en fin de chaîne" 'grep -q "iptables -A APLOMB-LAB -j DROP" routeur.sh'
verifier "retrait des règles" '"$APLOMB" routeur --mandat mandats/lab.yaml --source 172.30.10.0/24 --retrait | grep -q "iptables -X APLOMB-LAB"'

echo "--- Journal"
sleep 1
verifier "décisions Docker au journal" 'ls journal/docker*.jsonl > /dev/null 2>&1'
verifier "journal intact" '"$APLOMB" verify --journal journal > verify.log 2>&1'
echo "--- $ok vérifications réussies, $ko échec(s)"
[ "$ko" = 0 ]
