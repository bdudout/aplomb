#!/bin/sh
# Vérifie la preuve AnTT avec la version épinglée du dépôt officiel anthropics/rattle.
# Il faut rustup, un compilateur C, environ 9 Gio de mémoire ; ~7 min la première fois.
# Essayé sous Linux x86-64 (CI, avec le second noyau) et macOS arm64 (non pris en charge
# par Anthropic : ni cache, ni second noyau).
set -eu
ICI="$(cd "$(dirname "$0")" && pwd)"
COMMIT=3237c1496bb7566637d2bacf51c67d8c984d4e56
SRC="$ICI/.rattle"
if [ ! -d "$SRC/.git" ]; then
  git init -q "$SRC"
  git -C "$SRC" remote add origin https://github.com/anthropics/rattle
fi
git -C "$SRC" rev-parse -q --verify "$COMMIT^{commit}" >/dev/null || git -C "$SRC" fetch -q --depth 1 origin "$COMMIT"
git -C "$SRC" checkout -q "$COMMIT"
(cd "$SRC/antt" && cargo build -q --release -p antt -p antt-core)
ANTT="$SRC/antt/target/release/antt"
ANTT_CACHE_DIR="$(mktemp -d)"
export ANTT_CACHE_DIR
MUT="$ICI/.rattle/mutation"
trap 'rm -rf "$ANTT_CACHE_DIR" "$MUT"' EXIT
cd "$ICI/antt"
"$ANTT" check src
# Second noyau (celui qu'Anthropic a prouvé, Linux seulement) : il relit les termes écrits par
# le premier. Il lui faut un cache neuf rempli par une vérification du projet entier.
if [ "$(uname -s)" = Linux ]; then
  complet="$(mktemp -d)"
  ANTT_CACHE_DIR="$complet" "$ANTT" check . > /dev/null
  for t in ne_assouplit_pas respecte_les_planchers gel_total ne_durcit_pas_sans_raison; do
    "$SRC/antt/target/release/antt-core" --allow-native-ext nat --show "aplomb.$t" "$complet" > "$complet.txt" || { cat "$complet.txt"; exit 1; }
    echo "second noyau : $t"
  done
  rm -rf "$complet" "$complet.txt"
fi
# Une preuve qui accepte tout ne prouve rien : une règle fausse doit être refusée.
mkdir -p "$MUT/antt"
cp -R src "$MUT/antt/"
sed 's#\.\./\.rattle/antt/lib#../../antt/lib#' antt-project.json > "$MUT/antt/antt-project.json"
sed 's/^max_v deny gel = gel/max_v deny gel = deny/' src/Lib.antt > "$MUT/antt/src/Lib.antt"
! cmp -s src/Lib.antt "$MUT/antt/src/Lib.antt"
if (cd "$MUT/antt" && "$ANTT" check src > sortie.txt 2>&1); then
  echo "ÉCHEC : une règle fausse est acceptée"; exit 1
fi
grep -q "max_droite" "$MUT/antt/sortie.txt" || { cat "$MUT/antt/sortie.txt"; exit 1; }
echo "règle fausse refusée"
