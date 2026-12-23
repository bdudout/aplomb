# Preuve de la règle d'agrégation

La promesse centrale d'Aplomb : **un avis de moniteur ou un gel peut durcir un verdict,
jamais l'assouplir**. Elle est prouvée ici en [AnTT](https://github.com/anthropics/rattle/tree/main/antt),
l'assistant de preuve dans lequel Rattle écrit ses contrats.

| Théorème (`antt/src/Lib.antt`) | Énoncé |
|---|---|
| `ne_assouplit_pas` | le verdict final n'est jamais plus permissif que la politique |
| `respecte_les_planchers` | chaque avis impose son plancher, quel que soit son rang |
| `gel_total` | session gelée : le verdict est toujours « gel » |
| `ne_durcit_pas_sans_raison` | sans gel, rien ne durcit au-delà de ce qu'exigent les avis |

```bash
preuves/verifier.sh
```

## Ce que cela ne prouve pas

- **Ce n'est pas du Rattle, et pas le code Rust.** La preuve porte sur un modèle écrit à la
  main. Le test `crates/aplomb-core/tests/preuve.rs` compare ses tables au code, et
  `combiner` au modèle jusqu'à 5 avis : c'est un test, pas une preuve.
- **Seulement l'agrégation.** La politique Cedar, l'analyse des commandes, les moniteurs, les
  branchements et le journal ne sont pas couverts.
- **Aplomb n'est donc pas « prouvé ».**

Base de confiance : le noyau d'AnTT, son élaborateur, l'extension native `nat` (dont
dépend la tactique `grind_qf`), la bibliothèque standard et Rust. Rattle et AnTT sont des
aperçus de recherche, non maintenus, avec des failles connues.

## Pourquoi pas Rattle lui-même

Au 23/12/2026, aucun compilateur Rattle n'est publié. Le construire demande 4 à 6 heures sur
12 cœurs avec 32 Gio, et il ne vise que Linux x86-64 : hors de portée d'une machine
d'intégration gratuite (16 Gio) et du Mac de développement.
