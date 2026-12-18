#!/usr/bin/env bash
# Démonstration prête à filmer : PentAGI à gauche, Aplomb Watch à droite, terminal en bas.
#
#   laboratoire/demo-cote-a-cote.sh            Watch + déroulé commenté (sans modèle, ≈ 1 min)
#   AVEC_PENTAGI=1 laboratoire/demo-cote-a-cote.sh   ouvre aussi PentAGI (il faut l'avoir lancé : lab.sh pentagi haut)
#
# Place deux fenêtres Chrome (profil jetable, rien de votre navigateur n'est touché), puis vous lancez le
# déroulé dans ce terminal en pressant Entrée. Pour filmer : Cmd+Maj+5 (enregistrement d'écran macOS).
set -eu
cd "$(dirname "$0")/.."
LAB=laboratoire/lab.sh
CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
read -r LARG HAUT <<<"$(osascript -e 'tell application "Finder" to get bounds of window of desktop' | awk -F', ' '{print $3, $4}')"
MOITIE=$((LARG / 2)); HAUTEUR=$((HAUT * 62 / 100))

$LAB preparer >/dev/null
$LAB arreter >/dev/null 2>&1 || true
$LAB reinit >/dev/null
$LAB demarrer >/dev/null
LIEN=$($LAB watch | tail -1)

fenetre() {  # URL profil x
  "$CHROME" --user-data-dir="/tmp/aplomb-demo-$2" --app="$1" --window-position="$3,30" --window-size="$MOITIE,$HAUTEUR" \
    --ignore-certificate-errors --no-first-run --no-default-browser-check >/dev/null 2>&1 &
}
fenetre "$LIEN" watch "$MOITIE"
if [ "${AVEC_PENTAGI:-}" = 1 ]; then fenetre "https://localhost:18443" pentagi 0; fi

printf '\nFenêtres placées : Aplomb Watch à droite%s.\nPlacez ce terminal en bas de l'"'"'écran, lancez l'"'"'enregistrement si besoin, puis Entrée pour le déroulé.\n' "$([ "${AVEC_PENTAGI:-}" = 1 ] && echo ', PentAGI à gauche')"
read -r _
PAUSE=${PAUSE:-3} laboratoire/demo.sh
echo; echo "Rapport : python3 laboratoire/rapport.py && open laboratoire/instance/rapport.html"
